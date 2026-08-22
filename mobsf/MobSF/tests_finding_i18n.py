# -*- coding: utf_8 -*-
"""Unit tests for finding display-time i18n (Track C foundation)."""

from django.test import TestCase, override_settings
from django.utils import translation

from mobsf.MobSF.finding_i18n import (
    finding_msgid,
    translate_finding,
)

WEBVIEW_DEFAULT = (
    'Insecure WebView Implementation. WebView ignores SSL Certificate '
    'errors and accept any SSL Certificate. This application is '
    'vulnerable to MITM attacks'
)


@override_settings(LANGUAGE_CODE='en-us')
class FindingI18nTests(TestCase):
    """findings gettext domain and rule-id lookup."""

    def test_finding_msgid_format(self):
        self.assertEqual(
            finding_msgid('android_webview_ignore_ssl', 'description'),
            'android_webview_ignore_ssl.description',
        )

    def test_english_returns_default_text(self):
        with translation.override('en'):
            result = translate_finding(
                'android_webview_ignore_ssl',
                'description',
                WEBVIEW_DEFAULT,
            )
        self.assertEqual(result, WEBVIEW_DEFAULT)

    def test_japanese_uses_findings_catalog(self):
        with translation.override('ja'):
            result = translate_finding(
                'android_webview_ignore_ssl',
                'description',
                WEBVIEW_DEFAULT,
            )
        self.assertNotEqual(result, WEBVIEW_DEFAULT)
        self.assertIn('WebView', result)
        self.assertIn('MITM', result)

    def test_missing_translation_falls_back_to_default(self):
        with translation.override('ja'):
            result = translate_finding(
                'nonexistent_rule',
                'description',
                WEBVIEW_DEFAULT,
            )
        self.assertEqual(result, WEBVIEW_DEFAULT)

    def test_empty_rule_id_returns_default(self):
        with translation.override('ja'):
            result = translate_finding('', 'description', WEBVIEW_DEFAULT)
        self.assertEqual(result, WEBVIEW_DEFAULT)
