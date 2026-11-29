# CloudSeed SOC runbook

CloudSeed runs on an operator’s machine and provisions networks, bastions and Kubernetes infrastructure across AWS, GCP, Azure and VMware. A single incident may touch the local CLI, a generated stack and infrastructure already running with older settings. Record each affected target, OS, environment alias, source version and release channel. The SOC lead coordinates product remediation. The operator controls cloud identities, retained state and deployed resources. Follow the [organization SOC playbook](https://github.com/nimeshbuilds/.github/blob/main/bot/soc.md) and the [CloudSeed security policy](../SECURITY.md).

## Assign the boundary

| Reviewer | What to establish |
| --- | --- |
| Application and agent security | Identify whether the request arrived through the web console, MCP HTTP, MCP stdio or a CLI agent session. Check the configured authentication mode, how the target environment was selected, and where a human had to approve the operation. HTTP authentication can be explicitly disabled on the local MCP setup. [Web console](../cloudseed/webui.py) · [MCP tools and transports](../cloudseed/mcp.py) |
| Identity and secrets | Determine which cloud and service credentials the target operation needed and which subprocess received them. Scoping the inherited environment leaves the host user’s cloud SDK caches available. Check agent-facing output and persisted diagnostics separately. [Credential scope](../cloudseed/credential_scope.py) · [audit writer](../cloudseed/audit.py) |
| Infrastructure | Trace the affected default or explicit override through the matching Terraform target and Ansible playbook. Verify network access, remote-state controls, Kubernetes endpoint exposure or host hardening as applicable. Separate a template defect from an operator-selected setting and from deployed configuration drift. [Terraform targets](../terraform/) · [Ansible playbooks](../ansible/) |
| Release integrity | Identify the OS binary or image by digest. Compare the release manifest and corresponding SPDX inventory, then verify provenance for those bytes. Record version, platform and verification status. [Release workflow](../.github/workflows/release.yml) · [release verification tests](../tests/test_trusted_releases.py) |

## Triage and operator handoff

Use the [private vulnerability report](https://github.com/nimeshbuilds/cloudseed/security/advisories/new) for suspected vulnerabilities and coordinate fixes privately with the maintainer. CloudSeed supports `main` and the latest 0.x release. For an upstream advisory, identify the affected pin and distribution path and route the dependency issue upstream through its security process.

Correlate the operation time and exit status with the environment’s `logs/audit.jsonl` and the local owner’s account of what completed. Ask for the minimum redacted excerpt. The [evidence reader](../cloudseed/evidence.py) limits access to specific layouts and redacts before pagination. Keep raw Terraform state, kubeconfigs, VPN files, credentials and account IDs in the operator’s custody. Ask the operator to verify actual resource changes using their existing telemetry. A CLI success or failure alone cannot establish the final cloud state.

Escalate a suspected cross-environment credential disclosure, unexpected infrastructure change or mismatched release digest to the SOC lead immediately. Have the operator pause further operations on the affected target, preserve relevant records and identify the identity owner for credential rotation. For a suspect release, ask the release maintainer to pause distribution of that digest. Reconcile changes against retained state and a reviewed plan before an owner approves recovery.

## Verify the fix

In a disposable checkout with a temporary `CLOUDSEED_HOME` and no cloud credentials, use fixture suites such as `python3 -m unittest discover -s tests -p 'test_operation_security.py'`. Select `test_evidence_access.py`, `test_mcp_resource_bounds.py` or `test_trusted_releases.py` for their respective boundaries. For Terraform or Ansible changes, use the format, validation, mock-provider tests or syntax checks for the changed surface in [CI](../.github/workflows/tests.yml). Record the checks that ran and the provider targets covered. Close the source fix with its tested commit and released digest. Track operator verification of existing stacks as a separate recovery task.
