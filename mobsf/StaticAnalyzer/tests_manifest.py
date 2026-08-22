# -*- coding: utf_8 -*-
"""Unit tests for Android manifest analysis rules."""

from defusedxml.minidom import parseString

from django.test import TestCase
from django.utils.html import escape

from mobsf.StaticAnalyzer.views.android.manifest_analysis import (
    manifest_analysis,
)

CUSTOM_DANGEROUS = 'custom_permission_dangerous'
CUSTOM_NORMAL = 'custom_permission_normal'
CUSTOM_NAMING = 'custom_permission_naming'


def _analyze(body, packagename='com.example.app'):
    """Run manifest_analysis on a minimal AndroidManifest snippet."""
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android='
        '"http://schemas.android.com/apk/res/android"'
        f' package="{packagename}">'
        '<uses-sdk android:minSdkVersion="33"'
        ' android:targetSdkVersion="34"/>'
        f'{body}'
        '<application android:name=".App"/>'
        '</manifest>'
    )
    app_dic = {
        'md5': '0' * 32,
        'manifest_parsed_xml': parseString(xml),
        'manifest_namespace': 'android',
        'zipped': 'apk',
        'app_dir': '.',
    }
    man_data_dic = {
        'min_sdk': '33',
        'categories': [],
        'perm': {},
        'packagename': packagename,
    }
    return manifest_analysis(app_dic, man_data_dic)


def _rules(result):
    return [item['rule'] for item in result['manifest_anal']]


def _findings(result, rule):
    return [item for item in result['manifest_anal'] if item['rule'] == rule]


class CustomDangerousPermissionTests(TestCase):
    """JSSEC 5.2.2.2 custom permission protectionLevel checks."""

    def test_dangerous_protection_level_is_reported(self):
        """Flag custom permission defined as dangerous."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.BAD"'
            ' android:protectionLevel="dangerous"/>')
        hits = _findings(result, CUSTOM_DANGEROUS)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('com.example.permission.BAD', hits[0]['title'])
        self.assertIn('JSSEC 5.2.2.2', hits[0]['description'])

    def test_dangerous_hex_protection_level_is_reported(self):
        """Flag apktool/androguard hex encoding of dangerous."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.BAD"'
            ' android:protectionLevel="0x00000001"/>')
        self.assertIn(CUSTOM_DANGEROUS, _rules(result))

    def test_signature_protection_level_is_not_reported(self):
        """Do not flag custom permission defined as signature."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.GOOD"'
            ' android:protectionLevel="signature"/>')
        self.assertNotIn(CUSTOM_DANGEROUS, _rules(result))

    def test_normal_protection_level_is_not_dangerous(self):
        """Normal custom permission is not a dangerous finding."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.NORMAL"'
            ' android:protectionLevel="normal"/>')
        self.assertNotIn(CUSTOM_DANGEROUS, _rules(result))

    def test_omitted_protection_level_is_not_dangerous(self):
        """Omitted protectionLevel is normal, not dangerous."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.DEFAULT"/>')
        self.assertNotIn(CUSTOM_DANGEROUS, _rules(result))

    def test_uses_permission_is_not_reported(self):
        """Do not confuse uses-permission with a custom permission definition."""
        result = _analyze(
            '<uses-permission'
            ' android:name="android.permission.CAMERA"/>')
        self.assertNotIn(CUSTOM_DANGEROUS, _rules(result))

    def test_uses_permission_does_not_hide_custom_dangerous(self):
        """A uses-permission tag must not suppress a dangerous definition."""
        result = _analyze(
            '<uses-permission'
            ' android:name="android.permission.CAMERA"/>'
            '<permission'
            ' android:name="com.example.permission.BAD"'
            ' android:protectionLevel="dangerous"/>')
        self.assertEqual(len(_findings(result, CUSTOM_DANGEROUS)), 1)

    def test_permission_name_is_escaped(self):
        """Escape attacker-controlled permission names in findings."""
        result = _analyze(
            '<permission android:name="com.example.a&lt;b&gt;c"'
            ' android:protectionLevel="dangerous"/>')
        hits = _findings(result, CUSTOM_DANGEROUS)
        self.assertEqual(len(hits), 1)
        escaped = escape('com.example.a<b>c')
        self.assertIn(escaped, hits[0]['title'])
        self.assertIn(escaped, hits[0]['description'])
        self.assertNotIn('<b>', hits[0]['title'])
        self.assertNotIn('<b>', hits[0]['description'])


class CustomNormalPermissionTests(TestCase):
    """JSSEC 5.2.2.5 custom permission protectionLevel=normal checks."""

    def test_normal_protection_level_is_reported(self):
        """Flag custom permission defined as normal."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.NORMAL"'
            ' android:protectionLevel="normal"/>')
        hits = _findings(result, CUSTOM_NORMAL)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'info')
        self.assertIn('com.example.permission.NORMAL', hits[0]['title'])
        self.assertIn('JSSEC 5.2.2.5', hits[0]['description'])

    def test_normal_hex_protection_level_is_reported(self):
        """Flag apktool/androguard hex encoding of normal."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.NORMAL"'
            ' android:protectionLevel="0x00000000"/>')
        self.assertIn(CUSTOM_NORMAL, _rules(result))

    def test_omitted_protection_level_is_reported(self):
        """Android default is normal when protectionLevel is omitted."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.DEFAULT"/>')
        hits = _findings(result, CUSTOM_NORMAL)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'info')

    def test_signature_protection_level_is_not_reported(self):
        """Do not flag custom permission defined as signature."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.GOOD"'
            ' android:protectionLevel="signature"/>')
        self.assertNotIn(CUSTOM_NORMAL, _rules(result))

    def test_dangerous_is_not_reported_as_normal(self):
        """Dangerous custom permission uses the dangerous rule only."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.permission.BAD"'
            ' android:protectionLevel="dangerous"/>')
        self.assertNotIn(CUSTOM_NORMAL, _rules(result))
        self.assertIn(CUSTOM_DANGEROUS, _rules(result))

    def test_uses_permission_is_not_reported(self):
        """Do not confuse uses-permission with a custom permission definition."""
        result = _analyze(
            '<uses-permission'
            ' android:name="android.permission.INTERNET"/>')
        self.assertNotIn(CUSTOM_NORMAL, _rules(result))

    def test_permission_name_is_escaped(self):
        """Escape attacker-controlled permission names in findings."""
        result = _analyze(
            '<permission android:name="com.example.a&lt;b&gt;c"'
            ' android:protectionLevel="normal"/>')
        hits = _findings(result, CUSTOM_NORMAL)
        self.assertEqual(len(hits), 1)
        escaped = escape('com.example.a<b>c')
        self.assertIn(escaped, hits[0]['title'])
        self.assertIn(escaped, hits[0]['description'])
        self.assertNotIn('<b>', hits[0]['title'])
        self.assertNotIn('<b>', hits[0]['description'])


class CustomPermissionNamingTests(TestCase):
    """JSSEC 5.2.2.6 custom permission name prefix checks."""

    def test_name_without_package_prefix_is_reported(self):
        """Flag custom permission that does not start with package."""
        result = _analyze(
            '<permission'
            ' android:name="foo.permission.READ"'
            ' android:protectionLevel="signature"/>')
        hits = _findings(result, CUSTOM_NAMING)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'info')
        self.assertIn('foo.permission.READ', hits[0]['title'])
        self.assertIn('com.example.app', hits[0]['title'])
        self.assertIn('JSSEC 5.2.2.6', hits[0]['description'])

    def test_name_with_package_prefix_is_not_reported(self):
        """Do not flag names that start with the package name."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.READ"'
            ' android:protectionLevel="signature"/>')
        self.assertNotIn(CUSTOM_NAMING, _rules(result))

    def test_package_prefix_without_permission_segment_is_ok(self):
        """Only require package prefix, not a literal .permission. segment."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.FOO"'
            ' android:protectionLevel="signature"/>')
        self.assertNotIn(CUSTOM_NAMING, _rules(result))

    def test_missing_package_skips_naming_check(self):
        """Skip naming rule when package name is unavailable."""
        result = _analyze(
            '<permission'
            ' android:name="foo.permission.READ"'
            ' android:protectionLevel="signature"/>',
            packagename='')
        self.assertNotIn(CUSTOM_NAMING, _rules(result))

    def test_uses_permission_is_not_reported(self):
        """Do not confuse uses-permission with a custom permission definition."""
        result = _analyze(
            '<uses-permission'
            ' android:name="android.permission.CAMERA"/>')
        self.assertNotIn(CUSTOM_NAMING, _rules(result))

    def test_permission_name_is_escaped(self):
        """Escape attacker-controlled permission names in findings."""
        result = _analyze(
            '<permission android:name="evil&lt;b&gt;name"'
            ' android:protectionLevel="signature"/>')
        hits = _findings(result, CUSTOM_NAMING)
        self.assertEqual(len(hits), 1)
        escaped = escape('evil<b>name')
        self.assertIn(escaped, hits[0]['title'])
        self.assertIn(escaped, hits[0]['description'])
        self.assertNotIn('<b>', hits[0]['title'])
        self.assertNotIn('<b>', hits[0]['description'])
