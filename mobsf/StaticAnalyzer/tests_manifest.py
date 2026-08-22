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
CUSTOM_SIG_PROVIDER = 'custom_permission_signature_not_enforced'
ACCOUNT_AUTH_PRIVATE = 'account_authenticator_service_not_private'
ACCOUNT_AUTH_LOGIN = 'account_authenticator_login_not_public'
PRIVATE_ACTIVITY_INTENT = 'private_activity_with_intent_filter'
PRIVATE_RECEIVER_INTENT = 'private_receiver_with_intent_filter'
PRIVATE_SERVICE_INTENT = 'private_service_with_intent_filter'
PRIVATE_PROVIDER_INTENT = 'private_provider_with_intent_filter'
EXPORTED_UNSPECIFIED = 'component_exported_unspecified'


def _analyze(
        body,
        packagename='com.example.app',
        application='<application android:name=".App"/>'):
    """Run manifest_analysis on a minimal AndroidManifest snippet."""
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android='
        '"http://schemas.android.com/apk/res/android"'
        f' package="{packagename}">'
        '<uses-sdk android:minSdkVersion="33"'
        ' android:targetSdkVersion="34"/>'
        f'{body}'
        f'{application}'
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
        'target_sdk': '34',
        'mainactivity': '',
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


class CustomSignaturePermissionProviderTests(TestCase):
    """JSSEC 5.2.2.3 signature permission provider-side definition checks."""

    def test_signature_without_component_enforcement_is_reported(self):
        """Flag signature permission not used to protect any component."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.SIG"'
            ' android:protectionLevel="signature"/>')
        hits = _findings(result, CUSTOM_SIG_PROVIDER)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('com.example.app.permission.SIG', hits[0]['title'])
        self.assertIn('JSSEC 5.2.2.3', hits[0]['description'])

    def test_signature_hex_without_enforcement_is_reported(self):
        """Flag apktool/androguard hex encoding of signature."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.SIG"'
            ' android:protectionLevel="0x00000002"/>')
        self.assertIn(CUSTOM_SIG_PROVIDER, _rules(result))

    def test_signature_orsystem_without_enforcement_is_reported(self):
        """Flag signatureOrSystem permission without component enforcement."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.SIGSYS"'
            ' android:protectionLevel="signatureOrSystem"/>')
        self.assertIn(CUSTOM_SIG_PROVIDER, _rules(result))

    def test_signature_enforced_on_activity_is_not_reported(self):
        """Provider-side definition protecting an activity is OK."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.SIG"'
            ' android:protectionLevel="signature"/>'
            '<activity android:name=".SecureActivity"'
            ' android:permission="com.example.app.permission.SIG"'
            ' android:exported="false"/>')
        self.assertNotIn(CUSTOM_SIG_PROVIDER, _rules(result))

    def test_signature_enforced_on_application_is_not_reported(self):
        """Application-level permission enforcement counts as provider-side."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.SIG"'
            ' android:protectionLevel="signature"/>',
            application=(
                '<application android:name=".App"'
                ' android:permission="com.example.app.permission.SIG"/>'
            ))
        self.assertNotIn(CUSTOM_SIG_PROVIDER, _rules(result))

    def test_signature_enforced_on_service_is_not_reported(self):
        """Provider-side definition protecting a service is OK."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.SIG"'
            ' android:protectionLevel="signature"/>'
            '<service android:name=".SecureService"'
            ' android:permission="com.example.app.permission.SIG"'
            ' android:exported="false"/>')
        self.assertNotIn(CUSTOM_SIG_PROVIDER, _rules(result))

    def test_normal_permission_is_not_reported(self):
        """Normal custom permissions use the normal rule, not this one."""
        result = _analyze(
            '<permission'
            ' android:name="com.example.app.permission.NORMAL"'
            ' android:protectionLevel="normal"/>')
        self.assertNotIn(CUSTOM_SIG_PROVIDER, _rules(result))

    def test_permission_name_is_escaped(self):
        """Escape attacker-controlled permission names in findings."""
        result = _analyze(
            '<permission android:name="com.example.app.a&lt;b&gt;c"'
            ' android:protectionLevel="signature"/>')
        hits = _findings(result, CUSTOM_SIG_PROVIDER)
        self.assertEqual(len(hits), 1)
        escaped = escape('com.example.app.a<b>c')
        self.assertIn(escaped, hits[0]['title'])
        self.assertIn(escaped, hits[0]['description'])
        self.assertNotIn('<b>', hits[0]['title'])
        self.assertNotIn('<b>', hits[0]['description'])


class AccountAuthenticatorServiceTests(TestCase):
    """JSSEC 5.3.2.1 Account Authenticator Service privacy checks."""

    def _auth_app(self, service_xml):
        return f'<application android:name=".App">{service_xml}</application>'

    _AUTH_SERVICE = (
        '<service android:name=".AuthenticationService"'
        ' {exported}>'
        '<intent-filter>'
        '<action android:name='
        '"android.accounts.AccountAuthenticator" />'
        '</intent-filter>'
        '<meta-data android:name='
        '"android.accounts.AccountAuthenticator"'
        ' android:resource="@xml/authenticator" />'
        '</service>'
    )

    def test_private_authenticator_service_is_not_reported(self):
        """Private authenticator Service with exported=false is OK."""
        service = self._AUTH_SERVICE.format(exported='android:exported="false"')
        result = _analyze('', application=self._auth_app(service))
        self.assertNotIn(ACCOUNT_AUTH_PRIVATE, _rules(result))

    def test_exported_authenticator_service_is_reported(self):
        """Flag authenticator Service explicitly exported."""
        service = self._AUTH_SERVICE.format(exported='android:exported="true"')
        result = _analyze('', application=self._auth_app(service))
        hits = _findings(result, ACCOUNT_AUTH_PRIVATE)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('.AuthenticationService', hits[0]['title'])
        self.assertIn('JSSEC 5.3.2.1', hits[0]['description'])

    def test_omitted_export_on_authenticator_service_is_reported(self):
        """Flag authenticator Service when exported is omitted."""
        service = self._AUTH_SERVICE.format(exported='')
        result = _analyze('', application=self._auth_app(service))
        self.assertIn(ACCOUNT_AUTH_PRIVATE, _rules(result))

    def test_meta_data_only_authenticator_service_is_detected(self):
        """Detect authenticator via meta-data without intent-filter."""
        service = (
            '<service android:name=".AuthService"'
            ' android:exported="true">'
            '<meta-data android:name='
            '"android.accounts.AccountAuthenticator"'
            ' android:resource="@xml/authenticator" />'
            '</service>')
        result = _analyze('', application=self._auth_app(service))
        self.assertIn(ACCOUNT_AUTH_PRIVATE, _rules(result))

    def test_regular_exported_service_is_not_reported(self):
        """Non-authenticator exported Service is out of scope."""
        service = (
            '<service android:name=".RegularService"'
            ' android:exported="true"/>')
        result = _analyze('', application=self._auth_app(service))
        self.assertNotIn(ACCOUNT_AUTH_PRIVATE, _rules(result))

    def test_service_name_is_escaped(self):
        """Escape attacker-controlled service names in findings."""
        service = (
            '<service android:name=".Auth&lt;Svc&gt;"'
            ' android:exported="true">'
            '<meta-data android:name='
            '"android.accounts.AccountAuthenticator"'
            ' android:resource="@xml/authenticator" />'
            '</service>')
        result = _analyze('', application=self._auth_app(service))
        hits = _findings(result, ACCOUNT_AUTH_PRIVATE)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Auth<Svc>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertIn(escaped, hits[0]['description'])
        self.assertNotIn('<Svc>', hits[0]['title'])


class AccountAuthenticatorLoginActivityTests(TestCase):
    """JSSEC 5.3.2.3 Account Authenticator login Activity checks."""

    _AUTH_SERVICE = (
        '<service android:name=".AuthenticationService"'
        ' android:exported="false">'
        '<intent-filter>'
        '<action android:name='
        '"android.accounts.AccountAuthenticator" />'
        '</intent-filter>'
        '<meta-data android:name='
        '"android.accounts.AccountAuthenticator"'
        ' android:resource="@xml/authenticator" />'
        '</service>'
    )

    def _auth_app(self, *components):
        body = ''.join(components)
        return f'<application android:name=".App">{body}</application>'

    def test_public_login_activity_is_not_reported(self):
        """Dialog login Activity with exported=true is OK."""
        login = (
            '<activity android:name=".LoginActivity"'
            ' android:exported="true"'
            ' android:theme="@android:style/Theme.Dialog"/>')
        result = _analyze(
            '', application=self._auth_app(self._AUTH_SERVICE, login))
        self.assertNotIn(ACCOUNT_AUTH_LOGIN, _rules(result))

    def test_private_login_activity_is_reported(self):
        """Flag dialog login Activity that is not exported."""
        login = (
            '<activity android:name=".LoginActivity"'
            ' android:exported="false"'
            ' android:theme="@android:style/Theme.Dialog"/>')
        result = _analyze(
            '', application=self._auth_app(self._AUTH_SERVICE, login))
        hits = _findings(result, ACCOUNT_AUTH_LOGIN)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('.LoginActivity', hits[0]['title'])
        self.assertIn('JSSEC 5.3.2.3', hits[0]['description'])

    def test_omitted_export_on_login_activity_is_reported(self):
        """Flag dialog login Activity when exported is omitted."""
        login = (
            '<activity android:name=".LoginActivity"'
            ' android:theme="@style/Theme.AppCompat.Dialog"/>')
        result = _analyze(
            '', application=self._auth_app(self._AUTH_SERVICE, login))
        self.assertIn(ACCOUNT_AUTH_LOGIN, _rules(result))

    def test_login_activity_without_authenticator_is_not_reported(self):
        """Dialog Activity is out of scope without an authenticator Service."""
        login = (
            '<activity android:name=".LoginActivity"'
            ' android:exported="false"'
            ' android:theme="@android:style/Theme.Dialog"/>')
        result = _analyze('', application=self._auth_app(login))
        self.assertNotIn(ACCOUNT_AUTH_LOGIN, _rules(result))

    def test_non_dialog_activity_is_not_reported(self):
        """Regular private Activity is not treated as login screen."""
        login = (
            '<activity android:name=".SettingsActivity"'
            ' android:exported="false"/>')
        result = _analyze(
            '', application=self._auth_app(self._AUTH_SERVICE, login))
        self.assertNotIn(ACCOUNT_AUTH_LOGIN, _rules(result))

    def test_activity_name_is_escaped(self):
        """Escape attacker-controlled activity names in findings."""
        login = (
            '<activity android:name=".Login&lt;Act&gt;"'
            ' android:exported="false"'
            ' android:theme="@android:style/Theme.Dialog"/>')
        result = _analyze(
            '', application=self._auth_app(self._AUTH_SERVICE, login))
        hits = _findings(result, ACCOUNT_AUTH_LOGIN)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Login<Act>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertNotIn('<Act>', hits[0]['title'])


class PrivateActivityIntentFilterTests(TestCase):
    """JSSEC 4.1.2.1 private Activity intent-filter checks."""

    def _activity_app(self, activity_xml):
        return f'<application android:name=".App">{activity_xml}</application>'

    def test_private_activity_with_intent_filter_is_reported(self):
        """Flag private Activity that declares an intent-filter."""
        activity = (
            '<activity android:name=".PrivateActivity"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.OPEN" />'
            '</intent-filter>'
            '</activity>')
        result = _analyze('', application=self._activity_app(activity))
        hits = _findings(result, PRIVATE_ACTIVITY_INTENT)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('.PrivateActivity', hits[0]['title'])
        self.assertIn('JSSEC 4.1.2.1', hits[0]['description'])

    def test_private_activity_without_intent_filter_is_not_reported(self):
        """Private Activity without intent-filter is OK."""
        activity = (
            '<activity android:name=".PrivateActivity"'
            ' android:exported="false"/>')
        result = _analyze('', application=self._activity_app(activity))
        self.assertNotIn(PRIVATE_ACTIVITY_INTENT, _rules(result))

    def test_exported_activity_with_intent_filter_is_not_reported(self):
        """Public Activity with intent-filter is out of scope."""
        activity = (
            '<activity android:name=".PublicActivity"'
            ' android:exported="true">'
            '<intent-filter>'
            '<action android:name="android.intent.action.VIEW" />'
            '</intent-filter>'
            '</activity>')
        result = _analyze('', application=self._activity_app(activity))
        self.assertNotIn(PRIVATE_ACTIVITY_INTENT, _rules(result))

    def test_activity_alias_private_with_intent_filter_is_reported(self):
        """Apply the same rule to activity-alias components."""
        activity = (
            '<activity-alias android:name=".AliasActivity"'
            ' android:targetActivity=".PrivateActivity"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.ALIAS" />'
            '</intent-filter>'
            '</activity-alias>')
        result = _analyze('', application=self._activity_app(activity))
        self.assertIn(PRIVATE_ACTIVITY_INTENT, _rules(result))

    def test_activity_name_is_escaped(self):
        """Escape attacker-controlled activity names in findings."""
        activity = (
            '<activity android:name=".Act&lt;X&gt;"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.OPEN" />'
            '</intent-filter>'
            '</activity>')
        result = _analyze('', application=self._activity_app(activity))
        hits = _findings(result, PRIVATE_ACTIVITY_INTENT)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Act<X>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertNotIn('<X>', hits[0]['title'])


class PrivateReceiverIntentFilterTests(TestCase):
    """JSSEC 4.2.2.1 private Broadcast Receiver intent-filter checks."""

    def _receiver_app(self, receiver_xml):
        return f'<application android:name=".App">{receiver_xml}</application>'

    def test_private_receiver_with_intent_filter_is_reported(self):
        """Flag private Broadcast Receiver that declares an intent-filter."""
        receiver = (
            '<receiver android:name=".PrivateReceiver"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.MY_ACTION" />'
            '</intent-filter>'
            '</receiver>')
        result = _analyze('', application=self._receiver_app(receiver))
        hits = _findings(result, PRIVATE_RECEIVER_INTENT)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('.PrivateReceiver', hits[0]['title'])
        self.assertIn('JSSEC 4.2.2.1', hits[0]['description'])

    def test_private_receiver_without_intent_filter_is_not_reported(self):
        """Private Broadcast Receiver without intent-filter is OK."""
        receiver = (
            '<receiver android:name=".PrivateReceiver"'
            ' android:exported="false"/>')
        result = _analyze('', application=self._receiver_app(receiver))
        self.assertNotIn(PRIVATE_RECEIVER_INTENT, _rules(result))

    def test_exported_receiver_with_intent_filter_is_not_reported(self):
        """Public Broadcast Receiver with intent-filter is out of scope."""
        receiver = (
            '<receiver android:name=".PublicReceiver"'
            ' android:exported="true">'
            '<intent-filter>'
            '<action android:name="android.intent.action.BOOT_COMPLETED" />'
            '</intent-filter>'
            '</receiver>')
        result = _analyze('', application=self._receiver_app(receiver))
        self.assertNotIn(PRIVATE_RECEIVER_INTENT, _rules(result))

    def test_receiver_name_is_escaped(self):
        """Escape attacker-controlled receiver names in findings."""
        receiver = (
            '<receiver android:name=".Recv&lt;X&gt;"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.MY_ACTION" />'
            '</intent-filter>'
            '</receiver>')
        result = _analyze('', application=self._receiver_app(receiver))
        hits = _findings(result, PRIVATE_RECEIVER_INTENT)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Recv<X>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertNotIn('<X>', hits[0]['title'])


class PrivateServiceIntentFilterTests(TestCase):
    """JSSEC 4.4.2.1 private Service intent-filter checks."""

    def _service_app(self, service_xml):
        return f'<application android:name=".App">{service_xml}</application>'

    def test_private_service_with_intent_filter_is_reported(self):
        """Flag private Service that declares an intent-filter."""
        service = (
            '<service android:name=".PrivateService"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.MY_ACTION" />'
            '</intent-filter>'
            '</service>')
        result = _analyze('', application=self._service_app(service))
        hits = _findings(result, PRIVATE_SERVICE_INTENT)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('.PrivateService', hits[0]['title'])
        self.assertIn('JSSEC 4.4.2.1', hits[0]['description'])

    def test_private_service_without_intent_filter_is_not_reported(self):
        """Private Service without intent-filter is OK."""
        service = (
            '<service android:name=".PrivateService"'
            ' android:exported="false"/>')
        result = _analyze('', application=self._service_app(service))
        self.assertNotIn(PRIVATE_SERVICE_INTENT, _rules(result))

    def test_exported_service_with_intent_filter_is_not_reported(self):
        """Public Service with intent-filter is out of scope."""
        service = (
            '<service android:name=".PublicService"'
            ' android:exported="true">'
            '<intent-filter>'
            '<action android:name="com.example.app.PUBLIC" />'
            '</intent-filter>'
            '</service>')
        result = _analyze('', application=self._service_app(service))
        self.assertNotIn(PRIVATE_SERVICE_INTENT, _rules(result))

    def test_account_authenticator_service_is_not_reported(self):
        """Account Authenticator Service may use intent-filter when private."""
        service = (
            '<service android:name=".AuthenticationService"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name='
            '"android.accounts.AccountAuthenticator" />'
            '</intent-filter>'
            '<meta-data android:name='
            '"android.accounts.AccountAuthenticator"'
            ' android:resource="@xml/authenticator" />'
            '</service>')
        result = _analyze('', application=self._service_app(service))
        self.assertNotIn(PRIVATE_SERVICE_INTENT, _rules(result))

    def test_service_name_is_escaped(self):
        """Escape attacker-controlled service names in findings."""
        service = (
            '<service android:name=".Svc&lt;X&gt;"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.MY_ACTION" />'
            '</intent-filter>'
            '</service>')
        result = _analyze('', application=self._service_app(service))
        hits = _findings(result, PRIVATE_SERVICE_INTENT)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Svc<X>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertNotIn('<X>', hits[0]['title'])


class PrivateProviderIntentFilterTests(TestCase):
    """JSSEC 4.3.2.1 private Content Provider intent-filter checks."""

    def _provider_app(self, provider_xml):
        return f'<application android:name=".App">{provider_xml}</application>'

    def test_private_provider_with_intent_filter_is_reported(self):
        """Flag private Content Provider that declares an intent-filter."""
        provider = (
            '<provider android:name=".PrivateProvider"'
            ' android:authorities="com.example.app.private"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.PROVIDER" />'
            '</intent-filter>'
            '</provider>')
        result = _analyze('', application=self._provider_app(provider))
        hits = _findings(result, PRIVATE_PROVIDER_INTENT)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'warning')
        self.assertIn('.PrivateProvider', hits[0]['title'])
        self.assertIn('JSSEC 4.3.2.1', hits[0]['description'])

    def test_private_provider_without_intent_filter_is_not_reported(self):
        """Private Content Provider without intent-filter is OK."""
        provider = (
            '<provider android:name=".PrivateProvider"'
            ' android:authorities="com.example.app.private"'
            ' android:exported="false"/>')
        result = _analyze('', application=self._provider_app(provider))
        self.assertNotIn(PRIVATE_PROVIDER_INTENT, _rules(result))

    def test_exported_provider_with_intent_filter_is_not_reported(self):
        """Public Content Provider with intent-filter is out of scope."""
        provider = (
            '<provider android:name=".PublicProvider"'
            ' android:authorities="com.example.app.public"'
            ' android:exported="true">'
            '<intent-filter>'
            '<action android:name="com.example.app.PUBLIC" />'
            '</intent-filter>'
            '</provider>')
        result = _analyze('', application=self._provider_app(provider))
        self.assertNotIn(PRIVATE_PROVIDER_INTENT, _rules(result))

    def test_provider_name_is_escaped(self):
        """Escape attacker-controlled provider names in findings."""
        provider = (
            '<provider android:name=".Prov&lt;X&gt;"'
            ' android:authorities="com.example.app.private"'
            ' android:exported="false">'
            '<intent-filter>'
            '<action android:name="com.example.app.PROVIDER" />'
            '</intent-filter>'
            '</provider>')
        result = _analyze('', application=self._provider_app(provider))
        hits = _findings(result, PRIVATE_PROVIDER_INTENT)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Prov<X>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertNotIn('<X>', hits[0]['title'])


class ComponentExportedUnspecifiedTests(TestCase):
    """JSSEC 4.x explicit android:exported checks."""

    def _component_app(self, component_xml):
        return f'<application android:name=".App">{component_xml}</application>'

    def test_activity_without_exported_is_reported(self):
        """Flag Activity that omits android:exported."""
        activity = '<activity android:name=".PrivateActivity"/>'
        result = _analyze('', application=self._component_app(activity))
        hits = _findings(result, EXPORTED_UNSPECIFIED)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['severity'], 'info')
        self.assertIn('Activity', hits[0]['title'])
        self.assertIn('.PrivateActivity', hits[0]['title'])
        self.assertIn('JSSEC 4.1.3.1', hits[0]['description'])

    def test_activity_with_exported_false_is_not_reported(self):
        """Do not flag when android:exported is explicit."""
        activity = (
            '<activity android:name=".PrivateActivity"'
            ' android:exported="false"/>')
        result = _analyze('', application=self._component_app(activity))
        self.assertNotIn(EXPORTED_UNSPECIFIED, _rules(result))

    def test_activity_with_intent_filter_only_is_not_reported(self):
        """Implicit export is covered by existing exported_intent_filter rule."""
        activity = (
            '<activity android:name=".PublicActivity">'
            '<intent-filter>'
            '<action android:name="android.intent.action.VIEW" />'
            '</intent-filter>'
            '</activity>')
        result = _analyze('', application=self._component_app(activity))
        self.assertNotIn(EXPORTED_UNSPECIFIED, _rules(result))
        self.assertIn('exported_intent_filter_exists', _rules(result))

    def test_service_without_exported_is_reported(self):
        """Flag Service that omits android:exported."""
        service = '<service android:name=".LocalService"/>'
        result = _analyze('', application=self._component_app(service))
        self.assertIn(EXPORTED_UNSPECIFIED, _rules(result))

    def test_receiver_without_exported_is_reported(self):
        """Flag Broadcast Receiver that omits android:exported."""
        receiver = '<receiver android:name=".LocalReceiver"/>'
        result = _analyze('', application=self._component_app(receiver))
        self.assertIn(EXPORTED_UNSPECIFIED, _rules(result))

    def test_provider_without_exported_is_reported(self):
        """Flag Content Provider that omits android:exported."""
        provider = (
            '<provider android:name=".LocalProvider"'
            ' android:authorities="com.example.app.provider"/>')
        result = _analyze('', application=self._component_app(provider))
        self.assertIn(EXPORTED_UNSPECIFIED, _rules(result))

    def test_component_name_is_escaped(self):
        """Escape attacker-controlled component names in findings."""
        activity = '<activity android:name=".Act&lt;X&gt;"/>'
        result = _analyze('', application=self._component_app(activity))
        hits = _findings(result, EXPORTED_UNSPECIFIED)
        self.assertEqual(len(hits), 1)
        escaped = escape('.Act<X>')
        self.assertIn(escaped, hits[0]['title'])
        self.assertNotIn('<X>', hits[0]['title'])
