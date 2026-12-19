"""Shared offline scope policy for recognition; no credentials."""
import re
from pathlib import Path
import yaml

BLOCK = re.compile(r'ansible-viko|^alibaba_viko_ecs_ansible$|^localhost$|^gcp_sin_definir_|^gcp_vikor?_fer_sap2$', re.I)
GROUPS = ('assessment_windows_password', 'assessment_linux_password', 'assessment_linux_key')
CATEGORIES = ('inactivos', 'sin_conectividad', 'migracion')
EXCLUDED = ('assessment_pendientes',) + tuple('assessment_' + key for key in CATEGORIES)
EXCEPTIONS = Path(__file__).resolve().parent / 'assessment_excepciones.yml'


def validate_exceptions(data):
    if not isinstance(data, dict) or not set(CATEGORIES[:2]) <= set(data) or set(data) - set(CATEGORIES):
        raise ValueError('Excepciones: se requieren inactivos y sin_conectividad; migracion es opcional')
    result = {}
    seen = set()
    for key in CATEGORIES:
        values = data.get(key, [])
        if not isinstance(values, list) or any(
            not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', v) for v in values
        ):
            raise ValueError('Excepciones: lista de aliases inválida: ' + key)
        if len(set(values)) != len(values) or seen.intersection(values):
            raise ValueError('Excepciones: aliases duplicados o superpuestos')
        result[key] = set(values)
        seen.update(values)
    return result


def read_exceptions(path=EXCEPTIONS):
    return yaml.safe_load(Path(path).read_text(encoding='utf-8'))
