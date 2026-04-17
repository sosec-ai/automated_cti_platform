# Local Secrets

This directory is for local secret files referenced by environment variables ending in `_FILE`.

Examples:

```bash
export MISP_API_KEY_FILE=/home/sola/automated_cti_platform/deployment/local-soc/secrets/misp_api_key
export SHUFFLE_API_KEY_FILE=/home/sola/automated_cti_platform/deployment/local-soc/secrets/shuffle_api_key
export WAZUH_API_PASSWORD_FILE=/home/sola/automated_cti_platform/deployment/local-soc/secrets/wazuh_api_password
```

The application config supports `${ENV_OR_FILE:VAR}` placeholders. Resolution order:

1. `VAR`
2. `VAR_FILE`

Keep this directory out of version control for real secrets.
