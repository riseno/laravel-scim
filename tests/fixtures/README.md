# Fixtures

Requests as their sources document them, so the tests send what identity providers send.

- `rfc7644/`: RFC 7644's examples, copied from the scim_v2 crate's `src/test_data/rfc7644` (MIT), each named by its section.
- `entra/`: Microsoft Entra ID's requests, from "Tutorial: Develop a SCIM endpoint for user provisioning" (updated 2026-09-16) and, as `legacy_*` and `flag_*`, from "Known issues with SCIM 2.0 protocol compliance" (updated 2026-02-05): without and with the `aadOptscim062020` flag.
- `okta/`: Okta's requests, from its "SCIM 2.0 protocol reference".

Example ids (Okta's `23a35c27-..`, Entra ID's `f648f8d5ea4e4cd38e9c`) are replaced with real ones in the tests.
