package collector

import (
	"context"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/pfrederiksen/aws-access-map/internal/policy"
	"github.com/pfrederiksen/aws-access-map/pkg/types"
)

// collectGroups collects IAM groups with their policies and members
func (c *Collector) collectGroups(ctx context.Context) ([]*types.Principal, map[string][]string, error) {
	if c.debug {
		fmt.Fprintln(os.Stderr, "DEBUG: Collecting IAM groups...")
	}

	var groups []*types.Principal
	groupMemberships := make(map[string][]string) // userARN -> []groupARN

	// List all groups with pagination
	paginator := iam.NewListGroupsPaginator(c.iamClient, &iam.ListGroupsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to list groups: %w", err)
		}

		for _, group := range page.Groups {
			groupARN := *group.Arn
			groupName := *group.GroupName

			if c.debug {
				fmt.Fprintf(os.Stderr, "DEBUG: Processing group: %s\n", groupName)
			}

			// Create principal for this group
			principal := &types.Principal{
				ARN:       groupARN,
				Type:      types.PrincipalTypeGroup,
				Name:      groupName,
				AccountID: extractAccountIDFromARN(groupARN),
				Policies:  []types.PolicyDocument{},
			}

			// Collect inline policies
			inlinePolicies, err := c.getGroupInlinePolicies(ctx, groupName)
			if err != nil {
				c.addWarning("IAM group %s: inline policies were not collected (%v). Access inherited from this group may be missing.", groupName, err)
			} else {
				principal.Policies = append(principal.Policies, inlinePolicies...)
			}

			// Collect attached managed policies
			attachedPolicies, err := c.getGroupAttachedPolicies(ctx, groupName)
			if err != nil {
				c.addWarning("IAM group %s: attached policies were not collected (%v). Access inherited from this group may be missing.", groupName, err)
			} else {
				principal.Policies = append(principal.Policies, attachedPolicies...)
			}

			// Get group members
			members, err := c.getGroupMembers(ctx, groupName)
			if err != nil {
				c.addWarning("IAM group %s: membership was not collected (%v). Users in this group may be missing its permissions.", groupName, err)
			} else {
				// Build membership map: userARN -> []groupARN
				for _, memberARN := range members {
					groupMemberships[memberARN] = append(groupMemberships[memberARN], groupARN)
				}
			}

			groups = append(groups, principal)
		}
	}

	if c.debug {
		fmt.Fprintf(os.Stderr, "DEBUG: Collected %d groups\n", len(groups))
	}

	return groups, groupMemberships, nil
}

// getGroupInlinePolicies fetches inline policies for a group
func (c *Collector) getGroupInlinePolicies(ctx context.Context, groupName string) ([]types.PolicyDocument, error) {
	var policies []types.PolicyDocument

	pager := iam.NewListGroupPoliciesPaginator(c.iamClient, &iam.ListGroupPoliciesInput{
		GroupName: &groupName,
	})
	for pager.HasMorePages() {
		listOutput, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}

		for _, policyName := range listOutput.PolicyNames {
			policyOutput, err := c.iamClient.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{
				GroupName:  &groupName,
				PolicyName: &policyName,
			})
			if err != nil {
				return nil, fmt.Errorf("get inline policy %s: %w", policyName, err)
			}

			if policyOutput.PolicyDocument != nil {
				policyDoc, err := policy.Parse(*policyOutput.PolicyDocument)
				if err != nil {
					c.addWarning("IAM group %s: could not parse inline policy %s (%v)", groupName, policyName, err)
					continue
				}
				policies = append(policies, *policyDoc)
			}
		}
	}

	return policies, nil
}

// getGroupAttachedPolicies fetches managed policies attached to a group
func (c *Collector) getGroupAttachedPolicies(ctx context.Context, groupName string) ([]types.PolicyDocument, error) {
	var policies []types.PolicyDocument

	pager := iam.NewListAttachedGroupPoliciesPaginator(c.iamClient, &iam.ListAttachedGroupPoliciesInput{
		GroupName: &groupName,
	})
	for pager.HasMorePages() {
		listOutput, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}

		for _, attachedPolicy := range listOutput.AttachedPolicies {
			if attachedPolicy.PolicyArn == nil {
				continue
			}

			policyDoc, err := c.getManagedPolicyDocument(ctx, *attachedPolicy.PolicyArn)
			if err != nil {
				return nil, fmt.Errorf("get managed policy %s: %w", *attachedPolicy.PolicyArn, err)
			}

			if policyDoc != nil {
				policies = append(policies, *policyDoc)
			}
		}
	}

	return policies, nil
}

// getGroupMembers fetches the list of users in a group
func (c *Collector) getGroupMembers(ctx context.Context, groupName string) ([]string, error) {
	var memberARNs []string

	pager := iam.NewGetGroupPaginator(c.iamClient, &iam.GetGroupInput{
		GroupName: &groupName,
	})
	for pager.HasMorePages() {
		output, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, user := range output.Users {
			if user.Arn != nil {
				memberARNs = append(memberARNs, *user.Arn)
			}
		}
	}

	return memberARNs, nil
}

// resolveGroupMemberships updates user principals with their group memberships
func (c *Collector) resolveGroupMemberships(users []*types.Principal, groupMemberships map[string][]string) {
	for _, user := range users {
		if memberships, exists := groupMemberships[user.ARN]; exists {
			user.GroupMemberships = memberships
			if c.debug {
				fmt.Fprintf(os.Stderr, "DEBUG: User %s is in %d groups\n", user.Name, len(memberships))
			}
		}
	}
}
