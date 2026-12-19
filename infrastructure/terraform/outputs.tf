# Outputs

output "cluster_endpoint" {
  description = "EKS cluster endpoint"
  value       = aws_eks_cluster.primary.endpoint
}

output "cluster_security_group_id" {
  description = "Security group ID attached to the EKS cluster"
  value       = aws_security_group.eks.id
}

output "cluster_name" {
  description = "Kubernetes Cluster Name"
  value       = aws_eks_cluster.primary.name
}

output "lb_dns_name" {
  description = "DNS name of load balancer"
  value       = aws_lb.primary.dns_name
}

output "cdn_domain_name" {
  description = "CloudFront distribution domain name"
  value       = aws_cloudfront_distribution.cdn.domain_name
}

output "primary_region" {
  description = "Primary AWS region"
  value       = var.aws_primary_region
}

output "secondary_region" {
  description = "Secondary AWS region"
  value       = var.aws_secondary_region
}

output "vpc_id" {
  description = "Primary VPC ID"
  value       = aws_vpc.primary.id
}

output "route53_zone_id" {
  description = "Route53 hosted zone ID"
  value       = aws_route53_zone.primary.zone_id
}
