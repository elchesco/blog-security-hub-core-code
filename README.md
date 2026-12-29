# Código del post: Security Hub core gratis

Archivos del post *Security Hub ahora es gratis (lo básico): el baseline de seguridad multi-cuenta que ya no tienes excusa para no tener*.

Placeholder de cuenta: `111122223333`. Los ARNs e IDs en las salidas son de recursos del lab que ya no existen.

## Carpetas

| Carpeta | Sección del post | Contenido | ¿Probado? |
|---|---|---|---|
| `01-management/` | Baseline, paso 1 | Delegated admin para CSPM y para el Security Hub nuevo (`--feature SecurityHubV2`) | `terraform validate` + `plan`; no aplicado |
| `02-security-account/` | Baseline, paso 2; Menos ruido | Core con plan explícito, aggregator, 2 automation rules, regla de Jira opcional | `validate` + `plan`; las llamadas al API de cada recurso sí corrieron en el lab. La regla de Jira no se probó |
| `03-config-logs/` | Config a CloudWatch Logs | `setup.sh` (entrega de configuration items) y dos queries de Logs Insights | Sí, en us-west-2 |
| `04-lab/` | Todo el lab | `lab.py` (fases `essentials-default`, `core`, `config`), `probe_desc.py`, `probe_fields.py` y la salida de cada corrida | Sí |

## Por qué no se usa `aws_securityhub_account_v2`

En el provider 6.75.0, el recurso llama a `EnableSecurityHubV2` sin `SecurityHubPlan`, y el API prende `SECURITYHUB_ESSENTIALS` cuando falta ese parámetro. `04-lab/essentials-output.jsonl` lo muestra. `02-security-account/main.tf` prende core por CLI y se niega a continuar si la cuenta ya está en Essentials.

## Correr el lab

```bash
python 04-lab/lab.py essentials-default   # us-west-1: gasta la prueba de Essentials de esa región
python 04-lab/lab.py core                 # us-east-1: costo $0
python 04-lab/lab.py config               # us-west-2: centavos; espera hasta 60 min
```

Cada fase limpia lo que crea, también si falla.

## Versiones

| Componente | Versión |
|---|---|
| Terraform | 1.17.3 |
| Provider hashicorp/aws | 6.75.0 |
| boto3 / botocore | 1.45.9 |
| Fecha del lab | 29 de diciembre de 2026 |
