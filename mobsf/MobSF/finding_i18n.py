"""Display-time i18n helpers for security findings (Track C).

Findings are stored in English at scan time. Translate at render time
using stable rule identifiers in the separate ``findings`` gettext domain.
Do not wrap scan-time strings with gettext.
"""
import gettext

from django.conf import settings
from django.utils import translation

FINDINGS_DOMAIN = 'findings'


def finding_msgid(rule_id, field):
    """Build a stable gettext msgid for a finding field."""
    return f'{rule_id}.{field}'


def _locale_dir():
    paths = getattr(settings, 'LOCALE_PATHS', None) or []
    return paths[0] if paths else None


def _findings_catalog(language):
    localedir = _locale_dir()
    if not localedir:
        return gettext.NullTranslations()
    try:
        return gettext.translation(
            FINDINGS_DOMAIN,
            localedir=localedir,
            languages=[language],
            fallback=True,
        )
    except OSError:
        return gettext.NullTranslations()


def translate_finding(rule_id, field, default_text, language=None):
    """Return a translated finding field or *default_text* when unavailable."""
    if not rule_id or not field:
        return default_text
    lang = language or translation.get_language() or settings.LANGUAGE_CODE
    if lang.startswith('en'):
        return default_text
    msgid = finding_msgid(rule_id, field)
    catalog = _findings_catalog(lang)
    translated = catalog.gettext(msgid)
    if not translated or translated == msgid:
        return default_text
    return translated


def localize_code_findings(code_analysis, language=None):
    """Translate code-analysis finding descriptions in place."""
    if not code_analysis:
        return
    findings = code_analysis.get('findings') or {}
    for rule_id, details in findings.items():
        metadata = details.get('metadata') or {}
        if 'description' not in metadata:
            continue
        metadata['description'] = translate_finding(
            rule_id,
            'description',
            metadata['description'],
            language,
        )


def localize_manifest_findings(manifest_analysis, language=None):
    """Translate manifest finding fields in place."""
    if not manifest_analysis:
        return
    for item in manifest_analysis.get('manifest_findings') or []:
        rule_id = item.get('rule')
        if not rule_id:
            continue
        for field in ('title', 'description', 'name'):
            if field not in item:
                continue
            item[field] = translate_finding(
                rule_id,
                field,
                item[field],
                language,
            )


def localize_behaviour_findings(behaviour, language=None):
    """Translate behaviour-analysis finding descriptions in place."""
    if not behaviour:
        return
    for rule_id, details in behaviour.items():
        metadata = details.get('metadata') or {}
        if 'description' not in metadata:
            continue
        metadata['description'] = translate_finding(
            rule_id,
            'description',
            metadata['description'],
            language,
        )


def localize_android_context(context, language=None):
    """Apply display-time finding translations to an Android scan context."""
    if not context:
        return context
    lang = language or translation.get_language() or settings.LANGUAGE_CODE
    if lang.startswith('en'):
        return context
    localize_code_findings(context.get('code_analysis'), lang)
    localize_manifest_findings(context.get('manifest_analysis'), lang)
    localize_behaviour_findings(context.get('behaviour'), lang)
    return context
