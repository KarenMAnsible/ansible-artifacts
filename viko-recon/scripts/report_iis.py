#!/usr/bin/env python3
"""Correlación conservadora de inventario local Windows; no conecta a equipos."""
import json
import sys

DOTNET = 'https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update'
OOB = 'https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-IIS-security-update-cve-2026-105519'
OS_INFO = 'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info'
CERT = 'https://www.cert.europa.eu/publications/security-advisories/2026-024'
MSRC = 'https://msrc.microsoft.com/update-guide/vulnerability/'
# Standard LTSC build thresholds. Hotpatch / other variants need manual review.
# Exact KBs are evidence, never a final corrected verdict.
WINDOWS = {
    14393: {'net': ['KB5134786', 'KB5137295'], 'iis': (9784, ['KB5143581'])},
    17763: {'net': ['KB5137290', 'KB5137289'], 'iis': (9625, ['KB5143582']), 'http': (9623, ['KB5134640'])},
    20348: {'net': ['KB5137287', 'KB5137284'], 'iis': (6019, ['KB5143584']), 'http': (6016, ['KB5133464'])},
    26100: {'net': ['KB5137282'], 'iis': (34034, ['KB5143580', 'KB5143588']), 'http': (34029, ['KB5134635', 'KB5134633'])},
}


def assess(e):
    rows = []
    def add(cve, component, severity, status, note, refs, threshold=None, kbs=None):
        rows.append(dict(cve=cve, component=component, severity=severity, status=status,
                         note=note, source=MSRC+cve, references=refs,
                         os_build_reference=threshold, kb_reference=kbs or [],
                         kb_observed=sorted(observed.intersection(kbs or []))))
    observed = {str(k).upper() for k in (e.get('hotfixes') or [])}
    cves = [('CVE-2026-142748','ASP.NET Framework','critical'),
            ('CVE-2026-105519','IIS','high'),
            ('CVE-2026-145705','HTTP.sys','high')]
    if e.get('status') != 'recolectado':
        for cve, comp, sev in cves:
            add(cve, comp, sev, 'no_evaluado', 'Acceso o recolección no completados.', [])
        return rows

    def as_int(value):
        try: return int(value)
        except (TypeError, ValueError): return None
    build, ubr = as_int(e.get('os_build')), as_int(e.get('os_ubr'))
    server = e.get('product_type') in (2, 3, '2', '3')
    matrix = WINDOWS.get(build, {}) if server else {}
    iis = e.get('iis_detectado')
    iis_ausente = iis is False and e.get('features_consultadas') is True and e.get('iis_express_detectado') is False
    classic = e.get('aspnet_clasico_detectado_por_caracteristica')
    if iis_ausente:
        netstate, netnote = 'no_detectado_en_alcance', 'No se detectó rol IIS ni IIS Express en las rutas consultadas; no se prueban otras instalaciones o aplicaciones.'
    elif iis is not True or classic is not True:
        netstate, netnote = 'requiere_validacion', 'IIS/ASP.NET clásico o uso por aplicaciones no confirmado; revisar DLL, sitios y otras instalaciones.'
    elif observed.intersection(matrix.get('net', [])):
        netstate, netnote = 'evidencia_actualizacion_requiere_validacion', 'Hay un KB de referencia de .NET (según rama). Confirmar ramas efectivas, versiones de DLL, reinicio y actualización aplicable.'
    else:
        netstate, netnote = 'requiere_validacion_prioritaria', 'IIS y ASP.NET clásico detectados; no hay evidencia de KB exacto esperado. Verificar rama .NET, revisiones acumulativas y archivos; ausencia de KB no demuestra vulnerabilidad.'
    add(*cves[0], netstate, netnote, [DOTNET], kbs=matrix.get('net'))

    def os_status(key):
        target = matrix.get(key)
        if not target:
            return 'requiere_validacion', 'SO o variante fuera de matriz comprobada; no se concluye no afectado.', None, []
        minimum, kbs = target
        threshold = f'{build}.{minimum}'
        if observed.intersection(kbs) or (ubr is not None and ubr >= minimum):
            return ('evidencia_actualizacion_requiere_validacion',
                    'KB de referencia o build compatible observado. Confirmar variante, estado del paquete, reinicio y versión cargada. No acredita mitigación por sí solo.', threshold, kbs)
        if ubr is not None and ubr < minimum:
            return ('requiere_validacion_prioritaria',
                    'Build inferior a referencia LTSC estándar. Confirmar variante Hotpatch, actualización aplicable y posibles reemplazos; no confirma exposición.', threshold, kbs)
        return 'requiere_validacion', 'Build incompleto; comprobar KB aplicable y reinicio.', threshold, kbs

    if iis_ausente:
        target = matrix.get('iis')
        status, note, threshold, kbs = ('no_detectado_en_alcance', 'No se detectó IIS ni IIS Express en el alcance; validar otras instalaciones.', None, target[1] if target else [])
    elif iis is True:
        status, note, threshold, kbs = os_status('iis')
        note += ' Revisar controles de acceso; IIS Express tiene aplicabilidad propia.'
    elif e.get('iis_express_detectado') is True:
        status, note, threshold, kbs = 'requiere_validacion', 'IIS Express detectado; revisar actualizaciones específicas de Visual Studio y configuración.', None, []
    else:
        status, note, threshold, kbs = 'requiere_validacion', 'Consulta IIS incompleta.', None, matrix.get('iis', (None, []))[1]
    add(*cves[1], status, note, [OOB, OS_INFO], threshold, kbs)
    # HTTP.sys can be used without IIS. Server 2016 is not in the published affected-product list:
    # unknown, not safe. Even an absent file is not evidence of a globally safe system.
    status, note, threshold, kbs = os_status('http')
    add(*cves[2], status, note+' Independiente de la presencia de IIS; revisar controlador y uso efectivo.', [CERT, OS_INFO], threshold, kbs)
    return rows


if __name__ == '__main__':
    print(json.dumps(assess(json.load(sys.stdin)), ensure_ascii=True))
