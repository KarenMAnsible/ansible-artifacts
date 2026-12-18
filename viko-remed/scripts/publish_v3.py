"""V3 evidence: reuse the existing recoverable artifact publisher, without changing V2."""
import argparse
import json
from pathlib import Path
from datetime import datetime
import publish_reports as legacy


def text_report(host, instant):
    # The payload is constructed from observations and explicit change metadata,
    # not hostvars, environment variables, Vault dictionaries or connection credentials.
    lines = [
        'VIKO | REMEDIACION UNIVERSAL V3',
        'Equipo: ' + host['host'],
        'Familia: ' + host['family'],
        'Modo: ' + host['mode'],
        'Estado: ' + host['status'],
        'Fecha CDMX: ' + instant.isoformat(),
        'Plan SHA256: ' + host.get('plan_sha256', 'no_generado'),
        'Referencias de cambio/snapshot: declaradas por el operador, no verificadas en nube.',
        'No acredita cierre de CVE ni prueba funcional completa. No hay rollback automatico.',
        '',
        json.dumps(host, ensure_ascii=False, indent=2, sort_keys=True)
    ]
    return ('\ufeff' + '\r\n'.join(lines) + '\r\n').encode('utf-8')


def publish(payload, out, shared_root, job_id):
    # The old publisher guarantees collision-safe, private output and ZIP fallback.
    legacy.text_report = text_report
    receipt = legacy.publish(payload, out, shared_root, job_id)
    summary = []
    txt = []
    for host in payload['hosts']:
        summary.append({'host': host['host'], 'family': host['family'], 'status': host['status'],
                        'plan_sha256': host.get('plan_sha256', ''),
                        'apply_supported': host.get('plan', {}).get('apply_supported', False)})
        if legacy.shared_mount(shared_root) and (Path(shared_root) / 'TXT').is_dir():
            try:
                instant = datetime.fromisoformat(host['report_utc']).astimezone(legacy.CDMX)
                filename = 'RemediacionV3_{}_{}_job{}_{}.txt'.format(
                    legacy.slug(host['host'], 100), legacy.slug(host['family'], 30),
                    legacy.slug(job_id, 40), instant.strftime('%Y%m%d_%H%M%S'))
                target = Path(shared_root) / 'TXT' / filename
                legacy.write_exclusive(target, text_report(host, instant))
                txt.append(str(target))
            except (ValueError, OSError, KeyError):
                pass
    receipt['viko_remediacion_v3'] = summary
    receipt['viko_remediacion_v3_txt'] = txt
    receipt['viko_remediacion_v3_txt_status'] = 'guardado' if len(txt) == len(summary) else 'consultar_zip_artifacts_o_montaje_remediacion'
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--shared-root', required=True)
    parser.add_argument('--job-id', required=True)
    args = parser.parse_args()
    print(json.dumps(publish(json.loads(Path(args.input).read_text()), args.out, args.shared_root, args.job_id)))
