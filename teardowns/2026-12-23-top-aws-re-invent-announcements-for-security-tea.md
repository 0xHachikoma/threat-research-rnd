# Top AWS re:Invent Announcements for Security Teams in 2026

wiz.io · 2026-12-07 · [read original ↗](https://www.wiz.io/blog/top-aws-reinvent-announcements-for-security-teams-in-2026)

---

> **Context:** Modern cloud architectures are shifting toward autonomous agentic workloads, requiring dynamic, short-lived credential scoping and robust identity tracking across complex multi-account environments.

> **Mental Model:** Treat emerging agent identities and resource-sharing primitives as high-privilege blast radius expanders that require strict auditing via propagated context.

### Key Terms Glossary
- **sts:GetScopedCredentials:** An API action that allows the creation of new AWS sessions with more narrowly restricted permission scopes derived from existing credentials. Link [GetScopedCredentials - AWS Security Token Service](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) directly.
- **Trusted Identity Propagation:** A mechanism that ensures user and group context flows securely across service boundaries so downstream audit logs preserve original actors. Link [Trusted identity propagation overview - AWS IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/trustedidentitypropagation-overview.html?refid=d8ec3b19-0f37-4f8c-8c12-189f913e205c) directly.
- **Automated Internet Firewall:** A feature that natively applies Network Firewall and NAT capabilities at the internet gateway level of VPCs without requiring manual route table modifications. Link [How Automated Internet Firewall works - AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html) directly.
- **Internet Gateway Routing:** The network path configuration used to route traffic in and out of a VPC, now inspectable via automated perimeter controls. Link [Add internet access to a subnet - Amazon Virtual Private Cloud](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-igw.html) directly.

### Introduction

![Top AWS re:Invent Announcements for Security Teams in 2026](https://www.datocms-assets.com/75231/1796654653-re-invent-recap.png?fm=webp)

AWS’s largest event of the year, re:Invent, just took place.  During the conference, and in the two weeks prior, AWS announces many more new features and services than any other time of year.  In this post I've selected my favorite announcements of the past 3 weeks.

### Agent identities

One theme from this year is that there needs to be a way to give each agent its own unique workload identity, without creating new IAM Roles for every agent. To accomplish that, first we have the new API [sts:GetScopedCredentials](https://aws.amazon.com/about-aws/whats-new/2026/11/sts-getscopedcredentials/) which allows you to quickly create a new session with more narrowly scoped permissions. However, this creates yet another policy type that you will have to debug for Access Denied errors, so AWS has released [IAM Access Troubleshooter](https://aws.amazon.com/about-aws/whats-new/2026/11/iam-access-troubleshooter/) which uses a new API GetRequestAuthorizationDetails to tell you the full authorization context and every policy evaluated.

Once you have a lot of identities, you want to be able to differentiate them in logs, so [Trusted Identity Propagation](https://aws.amazon.com/blogs/security/know-the-identity-behind-the-role-authorize-and-audit-with-trusted-identity-propagation/) was extended to ensure that as new sessions are created, information about the original identity is passed along with them in a way that cannot be modified, and which is recorded in CloudTrail for the actions taken by that identity.

You also want to be able to verify these workload identities outside of AWS, so AWS released [IAM for agent and workload identity](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-iam-agent-workload-identity/), which is based on SPIFFE.

> **Analyst Notes (Under the Hood):**
>
> - **Implicit assumption / prerequisite:** [GetScopedCredentials - AWS Security Token Service](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html) builds on existing IAM trust boundaries. If the parent role lacks permission to constrain or downscope its own privileges via policy variables, the API call fails. Attackers frequently abuse over-permissive chaining where a compromised primary role mints overly broad descendant sessions.
> - **Cross-OS / cross-domain transfer:** SPIFFE-based workload identity federation mirrors Kubernetes service account token volume projections and GCP workload identity pools. It replaces static long-lived credentials with cryptographically verifiable X.509 or JWT SVIDs, shifting detection from static access key age to ephemeral token lifespan and trust bundle validation.
> - **Mutable vs. invariant:** While session policies and token metadata can be tightly scoped, CloudTrail logs will show the *effective* principal as the assumed role session rather than the raw upstream user unless [Trusted identity propagation overview - AWS IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/trustedidentitypropagation-overview.html?refid=d8ec3b19-0f37-4f8c-8c12-189f913e205c) is explicitly integrated into the downstream resource policy. Audit logs risk losing context if analytics engines only query `userIdentity.principalId` without inspecting propagated claims.

### Agent access

AWS also wanted an easy way for agents to maintain access, and the easiest way historically to do that has been through long-lived access keys, which are bad, so AWS extended the lifespan of [AWS Sign-in](https://aws.amazon.com/about-aws/whats-new/2026/11/configurable-aws-sign-in-duration/) credentials to be valid for 90 days.  Luckily, AWS released a new tool called [Credential Daemon](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-credential-daemon/) which stores the credentials as encrypted files on disk and stores the encryption key for those in a hardware-backed key.  This provides a way to locally vend short-term creds based on the more long-lived credentials. Note there is a config setting called "duration_seconds" which is supported by some of the credential types to limit the lifespan of these credentials.

AWS also made it easier for agents to spin up new AWS accounts via an [aws signup](https://aws.amazon.com/about-aws/whats-new/2026/11/agentic-account-creation/) command. This should be concerning to security teams as the AWS accounts will not be created within their AWS Orgs, and therefore these rogue accounts will lack the visibility and guardrails they expect.  Historically, security teams could effectively identify rogue accounts by working with their finance team to identify AWS charges that were being expensed by employees.  However, it is now much easier to use AWS for free, so that tactic should not be relied on.

> **Analyst Notes (Under the Hood):**
>
> * **Implicit assumption / prerequisite:** Local daemons caching hardware-protected encryption keys rely entirely on the operating system's process isolation boundaries and kernel integrity. If an unprivileged execution context achieves arbitrary read access to the daemon's local encrypted storage files *concurrently* while the hardware token is unlocked or actively servicing requests, the cryptographic boundary is bypassed.
> * **Mutable vs. invariant:** Changing the `duration_seconds` configuration parameter reduces the active validity window of vended tokens, but it does *not* protect against an attacker harvesting the underlying persistent material before rotation occurs. Zero network hits during credential vending do not prove the parent credential file remains unread on disk.
> * **Human artifact / failure mode:** Automated agentic account creation outside AWS Organizations creates invisible shadow resources that completely bypass SCPs, CloudTrail organization trails, and centralized billing alerts, rendering traditional finance-based detection pipelines obsolete.

> **Reader Clarifications:**
>
> * **Q:** The post mentions a new 'Credential Daemon' that stores encrypted credentials on disk and uses a hardware-backed key. Since I'm on a personal macOS laptop, what hardware-backed key does this typically rely on (like the Secure Enclave), and how does it integrate with macOS APIs?
>   **A:** The provided article and documentation do not disclose whether macOS typically relies on the Secure Enclave or specific macOS APIs for the hardware-backed key.
> * **Q:** How does an 'aws signup' command allow spinning up new AWS accounts for free or without corporate billing integration, and what payment validation does AWS bypass in this agentic workflow?
>   **A:** The provided article and verified documentation do not disclose how the `aws signup` command allows spinning up new accounts for free or without corporate billing integration, nor do they detail what payment validation AWS bypasses.

### Domain security

AWS added Route 53 [record set protection](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-route-53-record-set-protection/) as a mitigation to help protect important domain records from being modified or deleted.  If someone has admin access in the account they can turn this off, but this adds another hurdle, and you could apply SCPs around this. Previously you could protect record sets with IAM conditions, but it was more complicated.

They also added Route 53 Domain [self-service restore](https://aws.amazon.com/about-aws/whats-new/2026/11/route-53-domains-self-service-restore/), which is an ability to restore expired or deleted domains without going through support.

### Network firewall

The [automated Internet firewall](https://aws.amazon.com/about-aws/whats-new/2026/11/network-firewall-automated-internet/) is an easy way to add firewall capability to an existing VPC without needing to change network routes.

> **Reader Clarifications:**
>
> * **Q:** How does the 'automated Internet firewall' add firewall capabilities to an existing VPC *without* needing to change network routes? Usually, traffic steering requires route table modifications (like pointing 0.0.0.0/0 to a firewall appliance or NAT gateway).
>   **A:** The automated internet firewall avoids route table changes by configuring Network Firewall with native NAT functionality directly at the internet gateway of your VPCs, as explained in [How Automated Internet Firewall works - AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html). The provided text does not disclose the underlying technical mechanics of how traffic is intercepted at the gateway without route modifications.
> * **Q:** How does the 'automated Internet firewall' intercept and filter traffic without requiring any changes to VPC route tables?
>   **A:** The provided section and documentation do not disclose how the automated Internet firewall intercepts and filters traffic without changing VPC route tables.

### Resource sharing

KMS keys can now be [shared](https://aws.amazon.com/about-aws/whats-new/2026/11/kms-key-sharing-resource-access-manager/) via RAM (Resource Access Manager) and Secrets Manager secrets can now be easily [replicated](https://aws.amazon.com/about-aws/whats-new/2026/11/secrets-manager-cross-account/) to other accounts. Both of these new capabilities allow important security resources to be shared or copied to other accounts.

AWS also added new reporting capabilities for cost allocation, with the goal being to help split costs across teams to the teams that are more heavily using that resource.  This was added for [S3](https://aws.amazon.com/about-aws/whats-new/2026/11/s3-split-cost-allocation/) to see the cost attribution to different prefixes and to [networking](https://aws.amazon.com/about-aws/whats-new/2026/11/secrets-manager-cross-account/) resources.  The reason I bring these up in a security context is these are free sources of additional logging information (although the S3 logs do require the S3 Storage Lens advanced tier).  They may not be the most useful usage data for security use cases, but being free makes them more interesting for security teams to know about.

There were many more big announcements, but these are the ones I think are most broadly interesting to security teams.

---

## 1. Primitive Transfer Bridge
- **macOS:** Local developer scripts and daemon processes requesting ephemeral tokens mimic agentic workload patterns, risking over-scoped credential persistence on personal machines.
- **AWS / IAM / Cloud:** Dynamic session restriction and cross-account KMS/Secrets sharing shift the security focus from static role boundaries to active token lineage and propagation tracing.
- **SaaS / Enterprise Apps:** Automated account creation and rogue service provisioning bypass centralized organizational guardrails, fragmenting enterprise visibility.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/pip install -q cryptography
cat << 'EOF' > /tmp/lab_demo.py
import json

def simulate_scoped_token(original_role, requested_policy):
    token_context = {
        "issuer": "aws-sts",
        "base_role": original_role,
        "constraints": requested_policy,
        "status": "scoped_successfully"
    }
    return json.dumps(token_context, indent=2)

if __name__ == "__main__":
    result = simulate_scoped_token("arn:aws:iam:123456789012:role/BaseAgentRole", {"Action": "s3:GetObject", "Resource": "*"})
    print(result)
EOF
/tmp/lab_venv/bin/python /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

---
## 3. Verified Sources & Further Reading
- **sts:GetScopedCredentials**: [GetScopedCredentials - AWS Security Token Service](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html)
- **Trusted Identity Propagation**: [Trusted identity propagation overview - AWS IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/trustedidentitypropagation-overview.html?refid=d8ec3b19-0f37-4f8c-8c12-189f913e205c)
- **How does the 'automated Internet firewall' add firewall capa**: [How Automated Internet Firewall works - AWS Network Firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html)
- **How does the 'automated Internet firewall' intercept and fil**: [Add internet access to a subnet - Amazon Virtual Private Cloud](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-igw.html)
