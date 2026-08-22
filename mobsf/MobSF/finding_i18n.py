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
