---
page_title: 'forge_resource_credential Resource - forge'
subcategory: ''
description: |-
  A credential Forge uses to connect to one Resource.
---

# forge_resource_credential (Resource)

Provider 0.10.0 manages destination credentials for HTTP/HTTPS, PostgreSQL, MySQL, Redis, MongoDB, Kubernetes, SSH, AWS, and Google Cloud. Assign the Resource to a Gateway before routing traffic. Forge keeps stored secrets on the server.

Forge checks for an exact service account, an exact user, one matching group, then a default credential. If no assignment applies, Forge rejects the connection. Only an explicit HTTPS `passthrough` credential forwards the client’s Authorization header.

For a Forge agent, set `agent_identities` to the agent IDs. Agents require an explicit assignment on a PostgreSQL Resource or an HTTPS Resource with automatic routing. A default credential does not grant an agent access.

Terraform 1.11 or newer is required. `secret` is write-only and sensitive, so
Terraform does not store its planned or state value. Supply it through a
sensitive ephemeral variable to keep the value out of saved plan configuration
too. To rotate the credential, increment `secret_version` and provide the
replacement `secret` in the same configuration change.

RDS and Aurora PostgreSQL or MySQL can instead use the Resource Gateway's AWS
workload identity. This stores no database password:

```hcl
resource "forge_resource_credential" "database_iam" {
  resource_id = forge_resource.database.id
  name        = "Application IAM access"
  kind        = "aws_rds_iam"
  username    = "forge_app"
  aws_region  = "us-west-2"
  # aws_role_arn = "arn:aws:iam::123456789012:role/forge-database"
  default     = true
}
```

Without `aws_role_arn`, the Gateway workload identity needs `rds-db:connect`
for the intended database user. With `aws_role_arn`, that role needs
`rds-db:connect`, while the Gateway identity needs `sts:AssumeRole` for the
exact role. Do not provide AWS access keys to Forge.

Kubernetes Resources for EKS clusters can sign short-lived cluster tokens with
the same AWS workload identity. This stores no cluster token:

```hcl
resource "forge_resource_credential" "cluster_iam" {
  resource_id          = forge_resource.platform_cluster.id
  name                 = "Platform cluster IAM access"
  kind                 = "aws_eks_iam"
  aws_region           = "us-west-2"
  aws_eks_cluster_name = "platform"
  # aws_role_arn = "arn:aws:iam::123456789012:role/forge-platform-cluster"
  default              = true
}
```

Map the Gateway identity, or `aws_role_arn` when set, to Kubernetes RBAC with
an EKS access entry or the `aws-auth` ConfigMap. EKS checks the token with STS,
so no extra IAM permission is needed beyond `sts:AssumeRole` for `aws_role_arn`.

HTTP APIs can use OAuth 2.0 client credentials. The Gateway requests and caches
a short-lived upstream bearer token after Resource Policy allows the operation
and any required operation approval has been satisfied. For unattended agents, use administrator approval and retry from the same run with the same credential. HTTPS assignments for Agent
identities use automatic routing. The Agent runtime approval-grant API applies
to direct PostgreSQL access.

```hcl
variable "orders_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "orders_service_account_id" {
  type        = string
  description = "ID of an active Forge service account with resources:connect"
}

resource "forge_resource_credential" "orders_oauth" {
  resource_id          = forge_resource.orders.id
  name                 = "Orders API temporary access"
  kind                 = "oauth2_client_credentials"
  oauth_token_endpoint = "https://identity.example.com/oauth/token"
  oauth_client_id      = "orders-agent"
  oauth_scopes         = ["orders.read", "orders.write"]
  oauth_audience       = "https://orders.example.com"
  secret               = var.orders_client_secret
  service_accounts     = [var.orders_service_account_id]
}
```

The token endpoint must use HTTPS and cannot redirect, and must accept HTTP
Basic client authentication. The client secret is write-only; only the
temporary bearer token is sent to the Resource.

When the destination identity provider supports OAuth 2.0 token exchange, the
Gateway can exchange the caller's short-lived Forge Resource token without a
stored client secret:

```hcl
resource "forge_resource_credential" "orders_identity_exchange" {
  resource_id          = forge_resource.orders.id
  name                 = "Orders API user access"
  kind                 = "oauth2_token_exchange"
  oauth_token_endpoint = "https://identity.example.com/oauth/token"
  oauth_client_id      = "forge-resource-client"
  oauth_scopes         = ["orders.read"]
  oauth_audience       = "orders-api"
  default              = true
}
```

Token exchange is keyless. The identity provider must trust the Forge issuer
and Resource token audience. Tokens are cached separately per caller and only
until shortly before their reported expiry.

```hcl
variable "database_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "forge_resource_credential" "database" {
  resource_id    = forge_resource.database.id
  name           = "Application account"
  kind           = "username_password"
  username       = "forge_app"
  secret         = var.database_password
  secret_version = 1
  default        = true
}
```

Import uses both parent and credential IDs:

```sh
terraform import forge_resource_credential.database resource_id/credential_id
```

Import never recovers a secret and initializes `secret_version` at `1`. Leave
`secret` unset and use version `1` until the next planned rotation.

## Schema

### Required

- `kind` (String) Authentication method: `username_password` or `aws_rds_iam` for PostgreSQL and MySQL, `username_password` for Redis and MongoDB, `bearer_token`, `aws_eks_iam`, or `none` for Kubernetes, `bearer_token`, `header`, `oauth2_client_credentials`, `oauth2_token_exchange`, or `none` for HTTP, `ssh_private_key` or `ssh_certificate` for SSH, `aws_iam_role` for AWS, and `gcp_service_account` for Google Cloud. HTTPS also supports `passthrough`, which forwards the client's `Authorization` header after policy and stores no secret.
- `name` (String)
- `resource_id` (String) Resource that uses this credential.

### Optional

- `default` (Boolean) Use when no identity-specific credential is assigned. (default: `false`)
- `agent_identities` (Set of String) Agent identity IDs assigned to this credential. Requires a PostgreSQL Resource or an HTTPS Resource with automatic routing.
- `aws_eks_cluster_name` (String) EKS cluster name for `aws_eks_iam`.
- `aws_region` (String) AWS Region for `aws_rds_iam`, `aws_eks_iam`, or `aws_iam_role`. The Gateway uses its AWS workload identity.
- `aws_role_arn` (String) Optional exact IAM role the Gateway assumes for `aws_rds_iam`, `aws_eks_iam`, or `aws_iam_role`.
- `gcp_service_account` (String) Optional Google service account the Gateway impersonates for `gcp_service_account`.
- `groups` (Set of String) Group IDs assigned to this credential.
- `header_name` (String) Destination header name for `header` credentials.
- `oauth_audience` (String) Optional audience for OAuth client credentials or token exchange.
- `oauth_client_id` (String) OAuth client ID. Required for client credentials and optional for token exchange.
- `oauth_scopes` (Set of String) Optional scopes requested for OAuth client credentials, token exchange, or `gcp_service_account` (`cloud-platform` when omitted).
- `oauth_token_endpoint` (String) HTTPS token endpoint for OAuth client credentials or token exchange.
- `secret` (String, Sensitive, Write-only) Credential secret for `username_password`, `bearer_token`, `header`, or `oauth2_client_credentials`, or the PEM private key for `ssh_private_key`. `ssh_certificate` stores no secret: Forge signs a short-lived certificate with the organization's SSH certificate authority. Required on create and when `secret_version` changes for those methods.
- `secret_version` (Number) For stored-secret methods, increase this value and provide `secret` to rotate the credential. (default: `1`)
- `service_accounts` (Set of String) Service account IDs assigned to this credential.
- `username` (String) Destination username for `username_password` or `aws_rds_iam`.
- `users` (Set of String) User IDs assigned to this credential.

### Read-Only

- `id` (String)
- `management_mode` (String) Where this credential is managed.
- `manager_id` (String) Terraform manager that owns this credential.
- `manager_instance` (String) Terraform workspace that owns this credential.
