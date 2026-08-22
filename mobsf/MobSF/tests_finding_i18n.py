# -*- coding: utf_8 -*-
"""Unit tests for finding display-time i18n (Track C foundation)."""

from django.test import TestCase, override_settings
from django.utils import translation

from mobsf.MobSF.finding_i18n import (
    finding_msgid,
    localize_android_context,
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


class LocalizeAndroidContextTests(TestCase):
    """In-place localization for Android scan contexts."""

    def test_localize_code_and_manifest_findings(self):
        context = {
            'code_analysis': {
                'findings': {
                    'android_webview_ignore_ssl': {
                        'metadata': {
                            'description': WEBVIEW_DEFAULT,
                        },
                    },
                },
            },
            'manifest_analysis': {
                'manifest_findings': [{
                    'rule': 'app_is_debuggable',
                    'title': 'Debug Enabled For App [android:debuggable=true]',
                    'description': (
                        'Debugging was enabled on the app which makes it '
                        'easier for reverse engineers to hook a debugger to'
                        ' it. This allows dumping a stack trace and accessing'
                        ' debugging helper classes.'
                    ),
                }],
            },
        }
        with translation.override('ja'):
            localize_android_context(context)
        code_desc = context['code_analysis']['findings'][
            'android_webview_ignore_ssl']['metadata']['description']
        manifest_title = context['manifest_analysis']['manifest_findings'][
            0]['title']
        self.assertNotEqual(code_desc, WEBVIEW_DEFAULT)
        self.assertIn('WebView', code_desc)
        self.assertIn('デバッグ', manifest_title)

    def test_english_context_is_unchanged(self):
        context = {
            'code_analysis': {
                'findings': {
                    'android_webview_ignore_ssl': {
                        'metadata': {'description': WEBVIEW_DEFAULT},
                    },
                },
            },
        }
        with translation.override('en'):
            localize_android_context(context)
        self.assertEqual(
            context['code_analysis']['findings'][
                'android_webview_ignore_ssl']['metadata']['description'],
            WEBVIEW_DEFAULT,
        )
