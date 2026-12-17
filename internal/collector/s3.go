package collector

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/pfrederiksen/aws-access-map/pkg/types"
)

// collectS3Resources collects S3 buckets and their bucket policies
func (c *Collector) collectS3Resources(ctx context.Context) ([]*types.Resource, error) {
	var resources []*types.Resource

	// List all buckets
	listOutput, err := c.s3Client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		c.addWarning("S3: could not list buckets (%v). Bucket policies were not collected.", err)
		return resources, nil
	}

	if c.debug {
		fmt.Printf("DEBUG: Found %d S3 buckets\n", len(listOutput.Buckets))
	}

	var unread int
	for _, bucket := range listOutput.Buckets {
		if bucket.Name == nil {
			continue
		}

		resource := &types.Resource{
			ARN:       fmt.Sprintf("arn:aws:s3:::%s", *bucket.Name),
			Type:      types.ResourceTypeS3,
			Name:      *bucket.Name,
			Region:    c.region, // S3 buckets are global but we use configured region
			AccountID: "",       // S3 doesn't expose owner account ID directly
		}

		// Try to get bucket policy
		policyOutput, err := c.s3Client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{
			Bucket: bucket.Name,
		})

		// It's OK if bucket doesn't have a policy
		if err != nil {
			// Check if it's a NoSuchBucketPolicy error (expected for buckets without policies)
			errStr := err.Error()
			if strings.Contains(errStr, "NoSuchBucketPolicy") || strings.Contains(errStr, "does not have a bucket policy") {
				// No policy is fine, continue
				resources = append(resources, resource)
				continue
			}

			if c.debug {
				fmt.Printf("DEBUG: Failed to get policy for bucket %s: %v\n", *bucket.Name, err)
			}
			unread++
			resources = append(resources, resource)
			continue
		}

		// Parse the policy if it exists
		if policyOutput.Policy != nil {
			policyDoc, err := c.parsePolicy(*policyOutput.Policy)
			if err != nil {
				if c.debug {
					fmt.Printf("DEBUG: Failed to parse policy for bucket %s: %v\n", *bucket.Name, err)
				}
				unread++
				resources = append(resources, resource)
				continue
			}
			resource.ResourcePolicy = policyDoc
		}

		resources = append(resources, resource)
	}

	if unread > 0 {
		c.addWarning("S3: %d bucket policies could not be read. Those buckets are included without a policy, so public or cross-account access on them may be missing.", unread)
	}

	return resources, nil
}
