---
description: "Container (Dockerfile, image, compose) and IaC (Terraform, Kubernetes, Helm) scan."
argument-hint: "[docker | iac] [Dockerfile path, image reference or IaC path]"
---

Scan the infrastructure the project ships. The first word picks `docker` or `iac`; with neither, run `detect_stack { project_path: "<project>" }` and do both where they apply — `docker` when `has_docker` or `has_compose` is true, `iac` when `has_iac` is (`has_terraform`, `has_kubernetes`, `has_ansible`) or when CloudFormation templates or Helm charts are present, which `detect_stack` does not flag but `scan_iac` does scan.

Arguments: $ARGUMENTS

## `docker` — containers

1. `scan_containers { project_path: "<project>", dockerfile_path: "<Dockerfile>" }` for the Dockerfile, and `scan_containers { project_path: "<project>", image: "<image reference>" }` when an image is named or built. With neither argument it scans `./Dockerfile`. One call covers:
   - Trivy — a Dockerfile config check, or an image's vulnerable OS and application packages, embedded secrets and misconfigurations;
   - hadolint on the Dockerfile, when it is installed (`install_toolchain { tools: ["hadolint"], dry_run: true }` shows how to add it);
   - a compose file at the project root: `privileged: true`, host networking, a mounted `docker.sock`, unpinned or `:latest` image tags, a database or admin panel published on every interface (`compose-exposed-service`), and a first account with an obvious password or none (`compose-default-login`);
   - for an image, its Sigstore signature, with cosign (`install_toolchain { tools: ["cosign"], dry_run: true }`): with `signer_identity` (or `signer_identity_regexp`) and `signer_issuer` (or `signer_issuer_regexp`) a real `cosign verify`, where a rejection is a high finding; without them only whether a signature and a signed SLSA provenance attestation exist. cosign checks the digest in `image_signature.checked`, which may not be the one Trivy scanned if the tag moved. Report `image_signature` as it is: `present_unverified` or `attestation_only_unverified` means nobody checked who signed, and `unknown` means the registry did not answer, or served a bundle cosign could not use (not "unsigned"; re-run if the registry was unstable). A junk or unverifiable signature is a rejection, never "no verdict". One registry fault is invisible to cosign — a referrers API answering with no index at all (400, 406, HTML) hides every attached signature (SECURITY.md) — so confirm a surprising "unsigned" before acting on it — ask the user for the expected signer (for a GitHub Actions build, the workflow URL and `https://token.actions.githubusercontent.com`) rather than calling the image trusted. cosign missing or `GUARDIAN_OFFLINE=1` is a gap, not a pass.
2. Checklist the tool does not automate — say so when you report them:
   - the base image: pinned by digest or at least an exact tag, from an official or trusted registry, recently rebuilt;
   - the container runs as a non-root `USER`;
   - compose: published ports of anything the scan does not know by name, `env_file` values, host bind mounts other than `docker.sock`, missing `read_only: true`.
3. Group the report as 🔴 image-level critical / 🟡 Dockerfile and compose smells / 🟢 nice-to-have.

## `iac` — infrastructure as code

1. `scan_iac { project_path: "<project>" }` — Trivy config over the whole project: Terraform, Kubernetes manifests, CloudFormation templates and Helm charts.
2. Checklist the tool does not automate — say so when you report them:
   - Terraform: no committed `terraform.tfstate` (`git ls-files "*.tfstate"`), no variable defaults that look like secrets, no `0.0.0.0/0` ingress, no public buckets, no IAM wildcards;
   - Kubernetes: a `securityContext`, no `privileged: true` or `hostNetwork: true`, resource limits set, no `:latest` tags;
   - Ansible — `scan_iac` does not cover it: `become: yes` overuse, plaintext passwords in vars, `no_log: false` on tasks that handle credentials.
3. Per file, the finding and the concrete fix (the IaC equivalent of a code snippet). When the project mixes IaC types, group by tool so the work can go to the right team.

Respond in the user's language (EN/PT/ES).
