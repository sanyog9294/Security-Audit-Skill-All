# AUDIT MODULE: CLOUD-NATIVE, KUBERNETES & SERVERLESS ARCHITECTURES
### Defensive AI Agent Audit Manual for AWS, GCP, Azure, Kubernetes, Containers, Service Mesh, Serverless & IaC

> **Audit Scope:** Strictly non-destructive configuration inspection across cloud control planes, Kubernetes clusters, serverless workloads, and Infrastructure-as-Code (Terraform/OpenTofu, Helm, Kustomize, CloudFormation, Pulumi). All verification uses read-only CLI queries and static manifest inspection.

---

## 0. AUDIT TAXONOMY & SEVERITY MODEL

- **Parent Weakness Classes / Tactics:** `Broken Access Control`, `Privilege Escalation`, `Insecure Configuration`, `Credential Access`, `Lateral Movement`, `Information Disclosure`, `Supply Chain Compromise`.
- **Qualitative Severity Tiers:**
  - **CRITICAL:** Unauthenticated public storage/database/kubelet/etcd exposure, cluster-admin sprawl reachable from standard workloads, or plaintext admin credentials in remote IaC state.
  - **HIGH:** Overprivileged IAM roles (`*`), IMDSv1 enabled on compute workloads, missing NetworkPolicies, privileged containers / host-socket mounts, or unverified mutable `:latest` images.
  - **MEDIUM:** Permissive Service Mesh mTLS (`PERMISSIVE`), Secrets in ConfigMaps/env vars without KMS encryption at rest, or overly permissive Serverless `/tmp` state reuse.
  - **LOW / INFORMATIONAL:** Hardening suggestions, tag governance drift, or unused policy definitions.

---

## 1. MULTI-CLOUD IAM & WORKLOAD IDENTITY AUDIT

### 1.1 AWS IAM, Cross-Account Trust & IMDSv2
```sh
# Inspect EC2 instances for IMDSv2 enforcement (HttpTokens MUST be 'required')
aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens,MetadataOptions.HttpPutResponseHopLimit]' --output table

# Audit role trust policies for missing ExternalId/SourceAccount or wildcard principals
aws iam list-roles --query 'Roles[].{Name:RoleName,Trust:AssumeRolePolicyDocument}' --output json

# Inspect inline/managed policies attached to application roles (check for Action:'*' or iam:PassRole on '*')
aws iam list-attached-role-policies --role-name <role>
```
- **Checks:**
  - **IMDSv1 Exposure:** Flag any compute instance with `HttpTokens = optional` (**HIGH**). Require `HttpTokens = required` and `HttpPutResponseHopLimit = 1` (or `2` only where nested container bridge requires it).
  - **IAM Wildcards & Escalation:** Flag `Action: "*"`, `Resource: "*"`, unconstrained `iam:PassRole`, `sts:AssumeRole` without resource constraints, or cross-account roles lacking `sts:ExternalId` / `aws:SourceAccount` / `aws:PrincipalOrgID` conditions (**HIGH–CRITICAL**).
  - **Root & MFA Hygiene:** Confirm Hardware/Phishing-resistant MFA on root accounts, zero root access keys, and short-lived STS sessions via SSO/OIDC rather than static IAM user access keys.

### 1.2 GCP IAM & Workload Identity Federation
```sh
# Check project IAM bindings for primitive roles (roles/owner, roles/editor) or public members
gcloud projects get-iam-policy <PROJECT_ID> --format=json

# Inventory user-managed Service Account JSON keys (target: zero long-lived downloaded keys)
gcloud iam service-accounts keys list --iam-account=<SA_EMAIL> --managed-by=user
```
- **Checks:** Enforce Workload Identity Federation for GKE/CI pipelines rather than exported JSON keys; forbid `allUsers`/`allAuthenticatedUsers` on IAM bindings; replace primitive `Editor`/`Owner` roles with granular predefined/custom roles (**HIGH**).

### 1.3 Azure IAM, Managed Identities & Entra Workload Trust
```sh
# Audit overbroad Owner/Contributor role assignments across subscriptions/resource groups
az role assignment list --all --query "[?roleDefinitionName=='Owner' || roleDefinitionName=='Contributor'].{Principal:principalName,Scope:scope,Role:roleDefinitionName}" --output table

# Inspect VM instances using system/user managed identities for least-privilege scope
az vm list --query "[].{Name:name,RG:resourceGroup,Identity:identity.type}" --output table
```
- **Checks:** Confirm OIDC Federated Identity Credentials constrain exact `sub` (repo/branch/environment) rather than organization-wide wildcards (**HIGH**).

---

## 2. CLOUD OBJECT STORAGE & KMS KEY GOVERNANCE

```sh
# AWS S3: Verify Account-Level & Bucket-Level Public Access Block
aws s3control get-public-access-block --account-id <ACCOUNT_ID>
aws s3api get-public-access-block --bucket <BUCKET_NAME>
aws s3api get-bucket-policy --bucket <BUCKET_NAME>

# GCP GCS: Verify Uniform Bucket-Level Access and Public Access Prevention
gcloud storage buckets describe gs://<BUCKET_NAME> --format="yaml(iamConfiguration)"

# Azure Storage: Verify allowBlobPublicAccess is False and HTTPS-only enabled
az storage account list --query "[].{Name:name,PublicBlob:allowBlobPublicAccess,HTTPSOnly:enableHttpsTrafficOnly,MinTLS:minimumTlsVersion}" --output table
```
- **Required Controls:**
  - Block public ACLs & policies globally unless explicitly designated for public static web assets (**CRITICAL** for sensitive data buckets).
  - Enforce TLS-only transport (`aws:SecureTransport: false` Deny policy / Azure `supportsHttpsTrafficOnly: true`), default KMS CMK encryption, access logging, and short TTLs on pre-signed URLs / SAS tokens scoped strictly to single object keys and minimum verbs (**HIGH**).
  - Audit KMS Key Policies to separate Key Administrators (`kms:PutKeyPolicy`, `kms:ScheduleKeyDeletion`) from cryptographic users (`kms:Decrypt`) scoped via `kms:ViaService` (**MEDIUM–HIGH**).

---

## 3. KUBERNETES CONTROL PLANE & RBAC AUDIT

```sh
# Identify subjects bound to cluster-admin or high-risk verbs (secrets, pods/exec, impersonate, escalate)
kubectl get clusterrolebindings,rolebindings -A -o json
kubectl auth can-i --list --as=system:serviceaccount:<namespace>:<sa-name>

# Check namespaces for Pod Security Admission (PSA) labels
kubectl get namespaces --show-labels

# Inspect etcd / API server encryption & anonymous auth config flags (read-only cluster inspect)
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations -o yaml
```

### 3.1 Kubernetes Audit Baseline Table
| Surface | Defect / Misconfiguration | Hardened Baseline | Severity |
| :--- | :--- | :--- | :--- |
| **RBAC Sprawl** | Workloads bound to `cluster-admin`, `secrets` `*` read, `pods/exec`, `impersonate`, `bind`, `escalate` | Namespace-scoped `Role` granting explicit resourceNames & minimal verbs; disable `automountServiceAccountToken` when API access unneeded | **CRITICAL** |
| **Control Plane / Kubelet** | `--anonymous-auth=true`, `--authorization-mode=AlwaysAllow`, exposed etcd port `2379` without client mTLS | `--anonymous-auth=false`, `--authorization-mode=Webhook`, mutual TLS on kubelet & etcd, private API server subnetting | **CRITICAL** |
| **etcd Secrets Encryption** | Unencrypted Secrets stored base64-only inside etcd; plaintext creds in `ConfigMap` / env literals | Configure `EncryptionConfiguration` (`aescbc`/`kms` v2) for etcd Secrets + External Secrets CSI / Vault tmpfs mounts | **HIGH** |
| **Admission Control** | OPA Gatekeeper / Kyverno webhooks set to `failurePolicy: Ignore` or missing `ValidatingAdmissionPolicy` | Enforce `failurePolicy: Fail` for policy gates with minimal system-namespace exclusions | **HIGH** |

---

## 4. CONTAINER RUNTIME & POD SECURITY ISOLATION

```sh
# Audit running pods for privileged flags, host namespaces, root UIDs, and hostPath volumes
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" hostPID="}{.spec.hostPID}{" hostNet="}{.spec.hostNetwork}{"\n"}{end}'
kubectl get pods -A -o jsonpath='{range .items[*].spec.containers[*]}{.image}{"\n"}{end}'
```
- **Mandatory Pod Security Standards (`restricted`) Checklist:**
  - [ ] Namespace enforces `pod-security.kubernetes.io/enforce: restricted`.
  - [ ] Zero containers with `securityContext.privileged: true`, `hostPID: true`, `hostIPC: true`, or `hostNetwork: true` (**CRITICAL**).
  - [ ] Zero `hostPath` mounts (especially `/var/run/docker.sock`, `/var/run/containerd.sock`, `/etc`, `/proc`, `/` — **CRITICAL**).
  - [ ] Enforced `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and `seccompProfile.type: RuntimeDefault` (**HIGH**).
  - [ ] Every container image pinned by immutable `@sha256:` digest rather than `:latest` or floating tags (**HIGH**).

---

## 5. NETWORK SEGMENTATION, SERVICE MESH & SERVERLESS

### 5.1 Kubernetes NetworkPolicies & Service Mesh mTLS
- **NetworkPolicy Coverage:** Confirm every non-system namespace enforces default-deny ingress + egress policies (`podSelector: {}`) paired with explicit allowlists for required ports/labels (**HIGH** if absent).
- **Service Mesh (`Istio` / `Linkerd`):**
  ```sh
  kubectl get peerauthentication,authorizationpolicy -A -o yaml
  ```
  Flag `mtls.mode: PERMISSIVE` in production namespaces (**MEDIUM**); enforce `STRICT` mTLS combined with explicit L7 `AuthorizationPolicy` rules denying unauthenticated workload calls.

### 5.2 Serverless Functions (AWS Lambda, Cloud Functions, Azure Functions)
- **IAM & Event Validation:** Verify each function owns a dedicated least-privilege execution role (no shared admin roles), resource policies pin `aws:SourceArn`/`SourceAccount`, and function handlers validate schema signatures on triggers (API Gateway, SQS, SNS, S3, Pub/Sub) (**HIGH**).
- **Warm State Isolation (`/tmp` & Globals):** Inspect handler code (`rg -n "/tmp/" src/`) to ensure deterministic temp filenames aren't shared across invocations and ephemeral files are cleaned in `finally` blocks (**MEDIUM**).
- **Egress & Secrets:** Verify runtime environment variables hold KMS-encrypted/Secret-Manager references rather than plaintext credentials, and egress routes through controlled VPC security groups where calling internal databases.

---

## 6. TERRAFORM, PULUMI, HELM & KUSTOMIZE IAC AUDIT

- **State File Protection:** Verify remote backends (`s3`, `gcs`, `azurerm`, Terraform Cloud) enforce KMS encryption at rest, versioning, state locking, and strict IAM access controls; confirm zero `.tfstate` files exist in Git history; prefer `ephemeral` write-only variables where supported (**CRITICAL** if plaintext secrets are exposed in unencrypted/readable state).
- **Static IaC Scanning:** Run `trivy config .`, `checkov -d .`, or `tfsec .` on all IaC directories.
- **Helm & Kustomize Integrity:** Pin OCI chart digests, enforce `values.schema.json` input validation on Helm inputs, avoid `--insecure-skip-tls-verify`, and inspect `kustomization.yaml` for unpinned external remote `https://` bases (**HIGH**).

---

## 6B. ENVIRONMENT PRECEDENCE DRIFT, EVENT IDENTITY & RUNTIME BOUNDARY AUDITING

**Parent Weakness Classes / Tactics:** `Security Misconfiguration`, `Broken Access Control`, `Privilege Escalation`

- **Rendered-Manifest Precedence Matrix:** Dev/staging `values.yaml`, Kustomize overlays, runtime flags, or region environment defaults frequently disable authentication, TLS/mTLS verification, or tenant isolation in deployed overlays. Always render final manifests (`helm template` / `kubectl kustomize` / Terraform plan inspection) across every maintained environment (`prod`, `staging`, `dev`) rather than auditing base templates alone.
- **Mesh & Trusted-Proxy Bypass Paths:** Inspect backend pods/containers for secondary HTTP ports, health/debug/metrics listeners, or legacy compatibility paths exposed outside the Istio/Envoy sidecar or ingress strip-header boundary; confirm fail-closed behavior if mesh/policy admission services time out or become unreachable.
- **Cloud Event-Source Envelope Verification:** Serverless/worker handlers triggered by Pub/Sub, SQS/SNS, EventBridge, or storage webhooks must authenticate provider-signed headers/tokens, verify `SourceArn`/`Account`/`Topic`/`Region` and replay bounds—never trust self-declared tenant/sender fields inside event JSON payloads.
- **Edge vs. Origin & Credential Renewal Fallbacks:** Audit serverless/edge middleware (`Cloudflare Workers`, `Lambda@Edge`, Next.js Edge) for differences in secret availability, IP/header forwarding, or caching relative to origin backends, and inspect startup/reconnect error handlers so credential mount/refresh outages fail closed rather than degrading to anonymous or default workload access.
- **Deployment Visibility Gate (`needs_validation`):** When cloud account IAM policies, VPC firewall attachments, KMS key policies, admission webhooks, or cluster runtime flags live outside the repository, classify as **`needs_validation`** with exact `az`/`aws`/`gcloud`/`kubectl` read-only owner commands rather than guessing live posture.

---

## 6C. MODERN DEVOPS PLATFORMS: GITOPS, SECRET ENGINES, PROXIES & OBSERVABILITY

| Platform Layer | High-Risk Flaw Pattern | Required Hardened Baseline | Severity |
| :--- | :--- | :--- | :---: |
| **GitOps (`ArgoCD` / `Flux`)** | Built-in `admin` enabled, wildcard `*` AppProject permissions, unverified Git webhook secrets, symlink/Helm `--enable-alpha-plugins` | Disable local `admin`, bind OIDC/SSO RBAC groups, sign commits (`GPG`/`Sigstore`), isolate `repo-server` network egress | **HIGH–CRITICAL** |
| **Secret Engines (`Vault` / `OpenBao`)** | Root tokens left unrevoked, Shamir keys on disk, overly broad Kubernetes auth `bound_service_account_names: *`, disabled audit log device | Auto-unseal via Cloud KMS, revoke root token after init, narrow `bound_service_account_namespaces` + short TTLs, immutable audit sink | **HIGH–CRITICAL** |
| **Ingress / Reverse Proxies (`NGINX` / `Envoy` / `Traefik` / `Caddy`)** | Exposed admin ports (`:9901` Envoy, `:8080` Traefik `--api.insecure`), `merge_slashes off` normalization mismatch, missing HTTP/2 stream caps | Bind admin ports strictly to `127.0.0.1` + auth, normalize paths consistently at edge & backend, enforce TLS 1.2+/1.3 | **HIGH–CRITICAL** |
| **Registries & Observability (`Harbor` / `Grafana` / `Prometheus`)** | Immutable tags disabled, anonymous Grafana (`GF_AUTH_ANONYMOUS_ENABLED=true`), Prometheus `/metrics` leaking PII/tokens | Require immutable tags + Cosign + push scanning, disable anonymous dashboards, scrub tokens from metrics/OTel exporters | **MEDIUM–HIGH** |

---

## 7. CLOUD-NATIVE AUDIT CHECKLIST

- [ ] Compute IMDSv2 enforced; zero long-lived static IAM access keys or exported GCP SA JSON keys.
- [ ] Cloud object storage Public Access Blocks active; KMS CMKs separate administrative and decryption duties.
- [ ] Kubernetes namespaces enforce `restricted` Pod Security Standard + default-deny `NetworkPolicy`.
- [ ] Zero privileged pods, zero container socket mounts, `etcd` encryption enabled, images pinned via `@sha256:` digests + signed.
- [ ] Service mesh mTLS set to `STRICT`; IaC state encrypted and KMS-locked; serverless roles function-scoped.
