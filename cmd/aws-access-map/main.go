package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/pfrederiksen/aws-access-map/internal/cache"
	"github.com/pfrederiksen/aws-access-map/internal/collector"
	"github.com/pfrederiksen/aws-access-map/internal/graph"
	"github.com/pfrederiksen/aws-access-map/internal/policy/conditions"
	"github.com/pfrederiksen/aws-access-map/internal/query"
	"github.com/pfrederiksen/aws-access-map/pkg/output"
	"github.com/pfrederiksen/aws-access-map/pkg/types"
	"github.com/spf13/cobra"
)

var (
	// Version information. GoReleaser and the Makefile override these via -X.
	version = "dev"
	commit  = "none"
	date    = "unknown"

	// Global flags
	profile string
	debug   bool
	region  string
	format  string

	// Cache flags
	useCache bool
	noCache  bool
	cacheTTL time.Duration

	// Condition evaluation context flags
	sourceIP     string
	mfa          bool
	orgID        string
	principalArn string
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "aws-access-map",
		Short: "Instant 'who can reach this?' mapping for AWS resources",
		Long: `aws-access-map builds a graph query engine over IAM and resource policies
to answer access questions about your AWS infrastructure.`,
	}

	// Global flags
	rootCmd.PersistentFlags().StringVar(&profile, "profile", "", "AWS profile to use")
	rootCmd.PersistentFlags().BoolVar(&debug, "debug", false, "Enable debug logging")
	rootCmd.PersistentFlags().StringVar(&region, "region", "", "AWS region (defaults to profile region)")
	rootCmd.PersistentFlags().StringVar(&format, "format", "text", "Output format (text|json)")

	// Cache flags
	rootCmd.PersistentFlags().BoolVar(&useCache, "cache", false, "Force use cached data (fail if cache missing or stale)")
	rootCmd.PersistentFlags().BoolVar(&noCache, "no-cache", false, "Force fresh collection, bypass cache")
	rootCmd.PersistentFlags().DurationVar(&cacheTTL, "cache-ttl", cache.DefaultTTL, "Cache TTL duration (default 24h)")

	// Condition evaluation context flags
	rootCmd.PersistentFlags().StringVar(&sourceIP, "source-ip", "", "Source IP address for condition evaluation (e.g., 203.0.113.50)")
	rootCmd.PersistentFlags().BoolVar(&mfa, "mfa", false, "Assume MFA is authenticated")
	rootCmd.PersistentFlags().StringVar(&orgID, "org-id", "", "Principal organization ID (e.g., o-123456)")
	rootCmd.PersistentFlags().StringVar(&principalArn, "principal-arn", "", "Principal ARN for condition evaluation")

	// Add commands
	rootCmd.AddCommand(versionCmd())
	rootCmd.AddCommand(collectCmd())
	rootCmd.AddCommand(whoCanCmd())
	rootCmd.AddCommand(pathCmd())
	rootCmd.AddCommand(reportCmd())
	rootCmd.AddCommand(cacheCmd())
	rootCmd.AddCommand(simulateCmd())

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

// buildEvaluationContext creates an evaluation context from CLI flags
func buildEvaluationContext() *conditions.EvaluationContext {
	ctx := conditions.NewDefaultContext()

	// Override defaults with CLI flags if provided
	if sourceIP != "" {
		ctx.SourceIP = sourceIP
	}
	if mfa {
		ctx.MFAAuthenticated = true
	}
	if orgID != "" {
		ctx.PrincipalOrgID = orgID
	}
	if principalArn != "" {
		ctx.PrincipalARN = principalArn
	}

	return ctx
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("aws-access-map version %s\n", version)
			fmt.Printf("commit %s\n", commit)
			fmt.Printf("built %s\n", date)
			fmt.Println("https://github.com/pfrederiksen/aws-access-map")
		},
	}
}

func collectCmd() *cobra.Command {
	var (
		outputFile  string
		includeSCPs bool
		allAccounts bool
		roleName    string
		incremental bool
	)

	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Collect IAM and resource policy data from AWS",
		Long:  `Fetches IAM policies, resource policies, SCPs, and role trust policies from your AWS account or entire organization.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCollect(outputFile, includeSCPs, allAccounts, roleName, incremental)
		},
	}

	cmd.Flags().StringVarP(&outputFile, "output", "o", "aws-access-data.json", "Output file for collected data")
	cmd.Flags().BoolVar(&includeSCPs, "include-scps", false, "Collect Service Control Policies from AWS Organizations (requires organizations:ListPolicies permission)")
	cmd.Flags().BoolVar(&allAccounts, "all-accounts", false, "Collect from all accounts in the organization (requires Organizations access)")
	cmd.Flags().StringVar(&roleName, "role-name", "OrganizationAccountAccessRole", "Role name to assume in member accounts (only with --all-accounts)")
	cmd.Flags().BoolVar(&incremental, "incremental", false, "After a full collection, compare it to the previous cache and report what changed")

	return cmd
}

func whoCanCmd() *cobra.Command {
	var action string

	cmd := &cobra.Command{
		Use:   "who-can <resource>",
		Short: "Find all principals that can perform an action on a resource",
		Long:  `Query which principals (users, roles, groups) can perform a specific action on a resource.`,
		Example: `  aws-access-map who-can s3://my-bucket --action s3:GetObject
  aws-access-map who-can arn:aws:kms:us-east-1:123456789012:key/abc --action kms:Decrypt`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resource := args[0]
			if action == "" {
				return fmt.Errorf("--action is required")
			}
			return runWhoCan(resource, action)
		},
	}

	cmd.Flags().StringVar(&action, "action", "", "AWS action to check (e.g., s3:GetObject)")
	_ = cmd.MarkFlagRequired("action")

	return cmd
}

func pathCmd() *cobra.Command {
	var (
		from   string
		to     string
		action string
	)

	cmd := &cobra.Command{
		Use:   "path",
		Short: "Find access paths from a principal to a resource",
		Long: `Discover all paths from a principal to a resource, including role assumption chains.

This command uses BFS to find both direct access and transitive access through role assumptions.
It will show all paths up to 5 hops (configurable max depth) and return up to 10 paths.`,
		Example: `  aws-access-map path \
    --from arn:aws:iam::123456789012:role/AppRole \
    --to arn:aws:s3:::sensitive-bucket \
    --action s3:GetObject`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if from == "" || to == "" || action == "" {
				return fmt.Errorf("--from, --to, and --action are all required")
			}
			return runPath(from, to, action)
		},
	}

	cmd.Flags().StringVar(&from, "from", "", "Source principal ARN")
	cmd.Flags().StringVar(&to, "to", "", "Target resource ARN or identifier")
	cmd.Flags().StringVar(&action, "action", "", "AWS action to check")
	_ = cmd.MarkFlagRequired("from")
	_ = cmd.MarkFlagRequired("to")
	_ = cmd.MarkFlagRequired("action")

	return cmd
}

func reportCmd() *cobra.Command {
	var (
		account  string
		highRisk bool
	)

	cmd := &cobra.Command{
		Use:   "report",
		Short: "Report high-risk access patterns",
		Long: `Analyze collected IAM and resource policies and report high-risk patterns
such as admin access, public exposure, privilege escalation, and missing MFA.

Findings are heuristics over the collected graph. Read docs/SECURITY.md before
treating a finding, or the absence of one, as a complete AWS authorization decision.`,
		Example: `  aws-access-map report --account 123456789012 --high-risk`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReport(account, highRisk)
		},
	}

	cmd.Flags().StringVar(&account, "account", "", "AWS account ID to report on")
	cmd.Flags().BoolVar(&highRisk, "high-risk", false, "Only show high-risk findings")

	return cmd
}

func cacheCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cache",
		Short: "Manage cached AWS data",
		Long:  `View and manage cached collection data. Cache speeds up repeated queries by storing previously collected AWS data.`,
	}

	// Add subcommands
	cmd.AddCommand(cacheClearCmd())
	cmd.AddCommand(cacheInfoCmd())

	return cmd
}

func cacheClearCmd() *cobra.Command {
	var accountID string

	cmd := &cobra.Command{
		Use:   "clear",
		Short: "Clear cached data",
		Long:  `Delete cached collection data. If --account is specified, only clear cache for that account. Otherwise, clear all cache.`,
		Example: `  aws-access-map cache clear
  aws-access-map cache clear --account 123456789012`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if accountID != "" {
				if err := cache.Clear(accountID); err != nil {
					return fmt.Errorf("failed to clear cache for account %s: %w", accountID, err)
				}
				fmt.Printf("Cache cleared for account %s\n", accountID)
			} else {
				if err := cache.Clear(""); err != nil {
					return fmt.Errorf("failed to clear all cache: %w", err)
				}
				fmt.Println("All cache cleared")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&accountID, "account", "", "AWS account ID to clear cache for (leave empty to clear all)")

	return cmd
}

func cacheInfoCmd() *cobra.Command {
	var accountID string

	cmd := &cobra.Command{
		Use:     "info",
		Short:   "Show cache information",
		Long:    `Display information about cached data for an account, including location and age.`,
		Example: `  aws-access-map cache info --account 123456789012`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if accountID == "" {
				return fmt.Errorf("--account is required")
			}

			filePath, modTime, err := cache.GetCacheInfo(accountID)
			if err != nil {
				return fmt.Errorf("failed to get cache info: %w", err)
			}

			if filePath == "" {
				fmt.Printf("No cache found for account %s\n", accountID)
				return nil
			}

			age := time.Since(modTime)
			fmt.Printf("Cache for account %s:\n", accountID)
			fmt.Printf("  Location: %s\n", filePath)
			fmt.Printf("  Modified: %s (%s ago)\n", modTime.Format(time.RFC3339), age.Round(time.Second))

			if age > cache.DefaultTTL {
				fmt.Printf("  Status: STALE (older than %s)\n", cache.DefaultTTL)
			} else {
				fmt.Printf("  Status: VALID (TTL: %s remaining)\n", (cache.DefaultTTL - age).Round(time.Second))
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&accountID, "account", "", "AWS account ID to show info for")
	_ = cmd.MarkFlagRequired("account")

	return cmd
}

func runCollect(outputFile string, includeSCPs bool, allAccounts bool, roleName string, incremental bool) error {
	// Validate format
	if format != "text" && format != "json" {
		return fmt.Errorf("invalid format: %s (must be 'text' or 'json')", format)
	}

	// Validate cache flags
	if useCache && noCache {
		return fmt.Errorf("--cache and --no-cache cannot both be specified")
	}

	// Validate multi-account flags
	if allAccounts && (useCache || noCache) {
		return fmt.Errorf("caching is not supported with --all-accounts (not yet implemented)")
	}

	ctx := context.Background()

	// Send progress messages to stderr when using JSON format
	logOutput := os.Stdout
	if format == "json" {
		logOutput = os.Stderr
	}

	// Handle multi-account collection separately
	if allAccounts {
		return runMultiAccountCollect(ctx, outputFile, roleName, logOutput)
	}

	var result *types.CollectionResult
	var err error
	usedCache := false

	// First, we need to get account ID to check cache
	// We'll create a temporary collector just to get the account ID
	col, err := collector.New(ctx, region, profile, debug, includeSCPs)
	if err != nil {
		return fmt.Errorf("failed to create collector: %w", err)
	}

	// Get account ID for cache lookup
	accountID, err := getAccountIDFromCollector(ctx, col)
	if err != nil {
		if debug {
			_, _ = fmt.Fprintf(logOutput, "DEBUG: Failed to get account ID for cache lookup: %v\n", err)
		}
		// Continue without cache if we can't get account ID
		accountID = ""
	}

	// Cache logic
	if useCache {
		// Force use cache - fail if not found or stale
		if accountID == "" {
			return fmt.Errorf("cannot use cache: failed to determine account ID")
		}

		_, _ = fmt.Fprintln(logOutput, "Loading from cache...")
		result, err = cache.Load(accountID, cacheTTL)
		if err != nil {
			return fmt.Errorf("failed to load from cache: %w", err)
		}
		if result == nil {
			return fmt.Errorf("no valid cache found for account %s (use --no-cache to collect fresh data)", accountID)
		}
		usedCache = true
		_, _ = fmt.Fprintln(logOutput, "Loaded from cache successfully")
	} else if !noCache && accountID != "" {
		// Default behavior: try cache first, fall back to collection
		if debug {
			_, _ = fmt.Fprintf(logOutput, "DEBUG: Checking cache for account %s...\n", accountID)
		}

		result, err = cache.Load(accountID, cacheTTL)
		if err != nil {
			if debug {
				_, _ = fmt.Fprintf(logOutput, "DEBUG: Cache load error: %v\n", err)
			}
			// Continue to collection on cache error
			result = nil
		}

		if result != nil {
			usedCache = true
			_, _ = fmt.Fprintln(logOutput, "Loaded from cache (use --no-cache to force fresh collection)")
		}
	}

	// If no cached result, collect fresh data
	if result == nil {
		var stats *cache.IncrementalStats

		// Check if incremental mode should be used
		if incremental && accountID != "" {
			// Try to load previous cache for incremental collection
			shouldUseIncremental, previousCache, err := cache.ShouldUseIncremental(accountID, cacheTTL)
			if err != nil && debug {
				_, _ = fmt.Fprintf(logOutput, "DEBUG: Incremental check error: %v\n", err)
			}

			if shouldUseIncremental && previousCache != nil {
				_, _ = fmt.Fprintln(logOutput, "Using incremental collection (delta mode)...")
				result, stats, err = cache.IncrementalCollect(ctx, col, previousCache)
				if err != nil {
					return fmt.Errorf("failed to collect data incrementally: %w", err)
				}

				if stats != nil && stats.Changes != nil {
					_, _ = fmt.Fprintf(logOutput, "Changes since previous cache: %d added, %d modified, %d removed. A full collection was still performed.\n",
						len(stats.Changes.Added), len(stats.Changes.Modified), len(stats.Changes.Removed))
				}
				if debug && stats != nil {
					cache.PrintIncrementalStats(stats, true)
				}
			} else {
				if debug {
					_, _ = fmt.Fprintln(logOutput, "DEBUG: No previous cache found, performing full collection...")
				}
				_, _ = fmt.Fprintln(logOutput, "Collecting AWS IAM data...")
				result, err = col.Collect(ctx)
				if err != nil {
					return fmt.Errorf("failed to collect data: %w", err)
				}
			}
		} else {
			// Normal full collection
			_, _ = fmt.Fprintln(logOutput, "Collecting AWS IAM data...")
			result, err = col.Collect(ctx)
			if err != nil {
				return fmt.Errorf("failed to collect data: %w", err)
			}
		}

		// Save to cache with metadata (unless --no-cache)
		if !noCache && result.AccountID != "" {
			// Use SaveWithMetadata to support incremental mode
			if err := cache.SaveWithMetadata(result.AccountID, result); err != nil {
				// Log warning but don't fail
				_, _ = fmt.Fprintf(logOutput, "Warning: failed to save to cache: %v\n", err)
			} else if debug {
				_, _ = fmt.Fprintf(logOutput, "DEBUG: Saved to cache with metadata for account %s\n", result.AccountID)
			}
		}
	}

	// Debug: Check statements before marshaling
	if debug && len(result.Principals) > 0 && len(result.Principals[0].Policies) > 0 {
		_, _ = fmt.Fprintf(logOutput, "DEBUG: First principal has %d policies\n", len(result.Principals[0].Policies))
		_, _ = fmt.Fprintf(logOutput, "DEBUG: First policy has %d statements\n", len(result.Principals[0].Policies[0].Statements))
	}

	// Save to file (always save as JSON)
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal data: %w", err)
	}

	if err := writePrivateFile(outputFile, data); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}

	// Print summary using output formatter
	if usedCache {
		_, _ = fmt.Fprintln(logOutput, "(Data loaded from cache)")
	}
	return output.PrintCollect(format, result, outputFile)
}

// getAccountIDFromCollector returns the caller's account so cache lookup can
// happen before a full collection. STS GetCallerIdentity is enough; it does
// not list IAM or resource policies.
func getAccountIDFromCollector(ctx context.Context, col *collector.Collector) (string, error) {
	return col.AccountID(ctx)
}

// writePrivateFile writes IAM collection JSON so only the current user can read it.
func writePrivateFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	// WriteFile does not change the mode of a file that already exists.
	return os.Chmod(path, 0o600)
}

func printCollectionWarnings(logOutput *os.File, result *types.CollectionResult) {
	if result == nil || len(result.Warnings) == 0 {
		return
	}
	_, _ = fmt.Fprintln(logOutput, "Collection incomplete:")
	for _, warning := range result.Warnings {
		_, _ = fmt.Fprintf(logOutput, "  - %s\n", warning)
	}
}

// resolveCollection loads a fresh cache entry or collects from AWS.
// saveCache is false for query commands so they cannot replace an SCP-inclusive
// cache with a collection that omitted organization policies.
func resolveCollection(ctx context.Context, logOutput *os.File, includeSCPs, saveCache bool) (*types.CollectionResult, error) {
	if useCache && noCache {
		return nil, fmt.Errorf("--cache and --no-cache cannot both be specified")
	}

	col, err := collector.New(ctx, region, profile, debug, includeSCPs)
	if err != nil {
		return nil, fmt.Errorf("failed to create collector: %w", err)
	}

	accountID, idErr := col.AccountID(ctx)
	if idErr != nil {
		if useCache {
			return nil, fmt.Errorf("cannot use cache: %w", idErr)
		}
		if debug {
			_, _ = fmt.Fprintf(logOutput, "DEBUG: Failed to get account ID for cache lookup: %v\n", idErr)
		}
		accountID = ""
	}

	if useCache {
		if accountID == "" {
			return nil, fmt.Errorf("cannot use cache: failed to determine account ID")
		}
		_, _ = fmt.Fprintln(logOutput, "Loading from cache...")
		result, err := cache.Load(accountID, cacheTTL)
		if err != nil {
			return nil, fmt.Errorf("failed to load from cache: %w", err)
		}
		if result == nil {
			return nil, fmt.Errorf("no valid cache found for account %s (use --no-cache to collect fresh data)", accountID)
		}
		_, _ = fmt.Fprintln(logOutput, "Loaded from cache successfully")
		return result, nil
	}

	if !noCache && accountID != "" {
		result, err := cache.Load(accountID, cacheTTL)
		if err != nil && debug {
			_, _ = fmt.Fprintf(logOutput, "DEBUG: Cache load error: %v\n", err)
		}
		if result != nil {
			_, _ = fmt.Fprintln(logOutput, "Loaded from cache (use --no-cache to force fresh collection)")
			return result, nil
		}
	}

	_, _ = fmt.Fprintln(logOutput, "Collecting AWS data...")
	result, err := col.Collect(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to collect data: %w", err)
	}

	if saveCache && !noCache && result.AccountID != "" {
		if err := cache.SaveWithMetadata(result.AccountID, result); err != nil {
			_, _ = fmt.Fprintf(logOutput, "Warning: failed to save to cache: %v\n", err)
		}
	}

	return result, nil
}

// runMultiAccountCollect handles collection from all accounts in an organization
func runMultiAccountCollect(ctx context.Context, outputFile string, roleName string, logOutput *os.File) error {
	_, _ = fmt.Fprintln(logOutput, "Collecting from all accounts in organization...")
	_, _ = fmt.Fprintf(logOutput, "Using role: %s\n", roleName)

	// Create collector with SCP collection enabled for organization-wide collection
	col, err := collector.New(ctx, region, profile, debug, true)
	if err != nil {
		return fmt.Errorf("failed to create collector: %w", err)
	}

	// Collect from all accounts
	result, err := col.CollectOrganization(ctx, roleName)
	if err != nil {
		return fmt.Errorf("failed to collect from organization: %w", err)
	}

	// Print summary
	_, _ = fmt.Fprintf(logOutput, "\nCollection complete:\n")
	_, _ = fmt.Fprintf(logOutput, "  Organization ID: %s\n", result.OrganizationID)
	_, _ = fmt.Fprintf(logOutput, "  Accounts succeeded: %d\n", result.SuccessCount)
	_, _ = fmt.Fprintf(logOutput, "  Accounts failed: %d\n", result.FailureCount)
	if len(result.FailedAccounts) > 0 {
		_, _ = fmt.Fprintf(logOutput, "  Failed account IDs: %v\n", result.FailedAccounts)
	}

	// Count total principals and resources
	totalPrincipals := 0
	totalResources := 0
	for _, accountResult := range result.Accounts {
		totalPrincipals += len(accountResult.Principals)
		totalResources += len(accountResult.Resources)
	}
	_, _ = fmt.Fprintf(logOutput, "  Total principals: %d\n", totalPrincipals)
	_, _ = fmt.Fprintf(logOutput, "  Total resources: %d\n", totalResources)
	_, _ = fmt.Fprintf(logOutput, "  SCPs collected: %d\n", len(result.SCPAttachments))
	for accountID, accountResult := range result.Accounts {
		if accountResult == nil || len(accountResult.Warnings) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(logOutput, "Collection incomplete for account %s:\n", accountID)
		for _, warning := range accountResult.Warnings {
			_, _ = fmt.Fprintf(logOutput, "  - %s\n", warning)
		}
	}

	// Save to file as JSON
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal data: %w", err)
	}

	if err := writePrivateFile(outputFile, data); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}

	_, _ = fmt.Fprintf(logOutput, "\nData saved to: %s\n", outputFile)
	return nil
}

func runWhoCan(resource, action string) error {
	// Validate format
	if format != "text" && format != "json" {
		return fmt.Errorf("invalid format: %s (must be 'text' or 'json')", format)
	}

	ctx := context.Background()

	// Send progress messages to stderr when using JSON format
	logOutput := os.Stdout
	if format == "json" {
		logOutput = os.Stderr
	}

	// Read a prior collect cache when it is fresh. Do not overwrite it: a query
	// collection does not include SCPs, and saving it would drop organization guardrails.
	result, err := resolveCollection(ctx, logOutput, false, false)
	if err != nil {
		return err
	}
	printCollectionWarnings(logOutput, result)

	_, _ = fmt.Fprintln(logOutput, "Building access graph...")
	g, err := graph.Build(result)
	if err != nil {
		return fmt.Errorf("failed to build graph: %w", err)
	}

	_, _ = fmt.Fprintf(logOutput, "Querying who can perform '%s' on '%s'...\n\n", action, resource)

	// Query the graph with evaluation context
	evalCtx := buildEvaluationContext()
	engine := query.New(g).WithContext(evalCtx)
	principals, err := engine.WhoCan(resource, action)
	if err != nil {
		return fmt.Errorf("query failed: %w", err)
	}

	// Print results using output formatter
	return output.PrintWhoCan(format, resource, action, principals)
}

func runPath(from, to, action string) error {
	// Validate format
	if format != "text" && format != "json" {
		return fmt.Errorf("invalid format: %s (must be 'text' or 'json')", format)
	}

	ctx := context.Background()

	// Send progress messages to stderr when using JSON format
	logOutput := os.Stdout
	if format == "json" {
		logOutput = os.Stderr
	}

	result, err := resolveCollection(ctx, logOutput, false, false)
	if err != nil {
		return err
	}
	printCollectionWarnings(logOutput, result)

	_, _ = fmt.Fprintln(logOutput, "Building access graph...")
	g, err := graph.Build(result)
	if err != nil {
		return fmt.Errorf("failed to build graph: %w", err)
	}

	_, _ = fmt.Fprintf(logOutput, "Finding paths from '%s' to '%s' for action '%s'...\n\n", from, to, action)

	// Query the graph with evaluation context
	evalCtx := buildEvaluationContext()
	engine := query.New(g).WithContext(evalCtx)
	paths, err := engine.FindPaths(from, to, action)
	if err != nil {
		return fmt.Errorf("query failed: %w", err)
	}

	// Print results using output formatter
	return output.PrintPaths(format, from, to, action, paths)
}

func runReport(account string, highRisk bool) error {
	// Validate format
	if format != "text" && format != "json" {
		return fmt.Errorf("invalid format: %s (must be 'text' or 'json')", format)
	}

	ctx := context.Background()

	// Send progress messages to stderr when using JSON format
	logOutput := os.Stdout
	if format == "json" {
		logOutput = os.Stderr
	}

	result, err := resolveCollection(ctx, logOutput, false, false)
	if err != nil {
		return err
	}
	printCollectionWarnings(logOutput, result)

	_, _ = fmt.Fprintln(logOutput, "Building access graph...")
	g, err := graph.Build(result)
	if err != nil {
		return fmt.Errorf("failed to build graph: %w", err)
	}

	_, _ = fmt.Fprintln(logOutput, "Analyzing for high-risk patterns...")

	// Query the graph with evaluation context
	evalCtx := buildEvaluationContext()
	engine := query.New(g).WithContext(evalCtx)
	findings, err := engine.FindHighRiskAccess()
	if err != nil {
		return fmt.Errorf("analysis failed: %w", err)
	}

	// Filter to only high-risk if flag is set
	if highRisk {
		filtered := make([]query.HighRiskFinding, 0)
		for _, f := range findings {
			if f.Severity == "CRITICAL" || f.Severity == "HIGH" {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}

	// Print results using output formatter
	return output.PrintReport(format, result.AccountID, findings)
}
