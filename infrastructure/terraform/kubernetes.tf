# Kubernetes Cluster Configuration

# EKS Cluster in primary region
resource "aws_eks_cluster" "primary" {
  name     = "ares-primary-cluster"
  role_arn = aws_iam_role.eks_cluster.arn
  version  = "1.28"

  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    security_group_ids      = [aws_security_group.eks.id]
    endpoint_public_access  = true
    endpoint_private_access = true
  }

  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]

  depends_on = [
    aws_iam_role_policy_attachment.eks_cluster_policy
  ]
}

# EKS Node Groups
resource "aws_eks_node_group" "primary" {
  cluster_name    = aws_eks_cluster.primary.name
  node_group_name = "ares-primary-nodes"
  node_role_arn   = aws_iam_role.eks_nodes.arn
  subnet_ids      = aws_subnet.private[*].id

  scaling_config {
    desired_size = 3
    max_size     = 10
    min_size     = 1
  }

  instance_types = ["m5.large", "m5.xlarge"]

  labels = {
    nodegroup = "ares-primary"
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_nodes_policy
  ]
}

# IAM Roles
resource "aws_iam_role" "eks_cluster" {
  name = "ares-eks-cluster-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "eks.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role" "eks_nodes" {
  name = "ares-eks-nodes-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      }
    ]
  })
}

# IAM Policy Attachments
resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
  role       = aws_iam_role.eks_cluster.name
}

resource "aws_iam_role_policy_attachment" "eks_nodes_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
  role       = aws_iam_role.eks_nodes.name
}

resource "aws_iam_role_policy_attachment" "eks_cni_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
  role       = aws_iam_role.eks_nodes.name
}

resource "aws_iam_role_policy_attachment" "eks_ecr_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
  role       = aws_iam_role.eks_nodes.name
}

# EKS Cluster in secondary region (DR)
resource "aws_eks_cluster" "secondary" {
  provider = aws
  region   = var.aws_secondary_region

  name     = "ares-secondary-cluster"
  role_arn = aws_iam_role.eks_cluster_secondary.arn
  version  = "1.28"

  vpc_config {
    subnet_ids              = aws_subnet_secondary.private[*].id
    security_group_ids      = [aws_security_group_secondary.eks.id]
    endpoint_public_access  = true
    endpoint_private_access = true
  }
}

# Secondary region resources
resource "aws_vpc" "secondary" {
  provider = aws
  region   = var.aws_secondary_region

  cidr_block = "10.1.0.0/16"
}

resource "aws_subnet_secondary" "private" {
  provider = aws
  region   = var.aws_secondary_region

  count      = 3
  vpc_id     = aws_vpc.secondary.id
  cidr_block = "10.1.${count.index + 10}.0/24"
}

resource "aws_iam_role" "eks_cluster_secondary" {
  provider = aws
  region   = var.aws_secondary_region

  name = "ares-eks-cluster-role-secondary"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "eks.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_security_group" "eks" {
  name        = "ares-eks-sg"
  description = "Security group for EKS"
  vpc_id      = aws_vpc.primary.id
}

resource "aws_security_group_secondary" "eks" {
  provider   = aws
  region     = var.aws_secondary_region
  name       = "ares-eks-sg-secondary"
  description = "Security group for EKS secondary"
  vpc_id      = aws_vpc.secondary.id
}
