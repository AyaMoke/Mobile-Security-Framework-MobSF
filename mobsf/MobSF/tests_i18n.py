# -*- coding: utf_8 -*-
"""Unit tests for UI internationalization (Phase 1)."""

from django.contrib.auth.models import User
from django.template.loader import render_to_string
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import translation

from mobsf.StaticAnalyzer.models import RecentScansDB, StaticAnalyzerAndroid

TEST_APK_MD5 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'


@override_settings(
    DISABLE_AUTHENTICATION='0',
    IDP_METADATA_URL='',
    IDP_SSO_URL='',
    IDP_ENTITY_ID='',
    IDP_X509CERT='',
    SP_ALLOW_PASSWORD='1',
)
class LoginI18nTests(TestCase):
    """Login screen language switching."""

    def setUp(self):
        self.client = Client()

    def test_login_page_default_english(self):
        """English strings are shown by default."""
        response = self.client.get(reverse('login'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Sign in to access')
        self.assertContains(response, 'Username')
        self.assertContains(response, 'Password')
        self.assertContains(response, 'Sign In')

    def test_login_page_japanese_after_set_language(self):
        """Japanese strings appear after language is switched."""
        response = self.client.post(
            reverse('set_language'),
            {'language': 'ja', 'next': reverse('login')},
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.get(reverse('login'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'サインインしてアクセス')
        self.assertContains(response, 'ユーザー名')
        self.assertContains(response, 'パスワード')
        self.assertContains(response, 'ログイン')

    def test_language_switcher_lists_supported_languages(self):
        """Language selector includes English and Japanese."""
        response = self.client.get(reverse('login'))
        self.assertContains(response, 'English')
        self.assertContains(response, '日本語')

    def test_nav_japanese_after_set_language(self):
        """Navigation menu is translated; About stays in English."""
        self.client.post(
            reverse('set_language'),
            {'language': 'ja', 'next': reverse('login')},
        )
        response = self.client.get(reverse('login'))
        self.assertContains(response, '最近のスキャン')
        self.assertContains(response, '静的解析')
        self.assertContains(response, '動的解析')
        self.assertContains(response, '寄付 ♥')
        self.assertContains(response, '検索')
        self.assertContains(response, 'ABOUT')
        self.assertNotContains(response, 'RECENT SCANS')
        self.assertNotContains(response, 'STATIC ANALYZER')

    def test_language_switcher_in_user_menu(self):
        """Language selector appears in the authenticated user menu."""
        user = User.objects.create_user('i18nuser', 'i18n@test.com', 'pass')
        self.client.force_login(user)
        response = self.client.get(reverse('recent'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '/i18n/setlang/')
        self.assertContains(response, 'English')
        self.assertContains(response, '日本語')
        self.assertContains(response, 'Language')


@override_settings(
    DISABLE_AUTHENTICATION='1',
)
class HomeI18nTests(TestCase):
    """Static analyzer home screen language switching."""

    def setUp(self):
        self.client = Client()

    def test_home_page_default_english(self):
        """Home upload screen shows English strings by default."""
        response = self.client.get(reverse('home'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Upload & Analyze')
        self.assertContains(response, 'Drag & Drop anywhere!')
        self.assertContains(response, 'Download & Scan Package')

    def test_home_page_japanese_after_set_language(self):
        """Home upload screen is translated after language switch."""
        self.client.post(
            reverse('set_language'),
            {'language': 'ja', 'next': reverse('home')},
        )
        response = self.client.get(reverse('home'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'アップロードして解析')
        self.assertContains(response, 'どこにでもドラッグ＆ドロップ！')
        self.assertContains(response, 'パッケージをダウンロードしてスキャン')
        self.assertContains(response, 'スキャン')
        self.assertContains(response, 'ABOUT')


@override_settings(
    DISABLE_AUTHENTICATION='1',
)
class RecentScansI18nTests(TestCase):
    """Recent scans page language switching."""

    def setUp(self):
        self.client = Client()

    def test_recent_scans_default_english(self):
        """Recent scans table labels are English by default."""
        response = self.client.get(reverse('recent'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Recent Scans')
        self.assertContains(response, 'APP')
        self.assertContains(response, 'SCAN DATE')
        self.assertContains(response, 'Items per page')
        self.assertContains(response, 'Previous')
        self.assertContains(response, 'Next')

    def test_recent_scans_japanese_after_set_language(self):
        """Recent scans page is translated after language switch."""
        self.client.post(
            reverse('set_language'),
            {'language': 'ja', 'next': reverse('recent')},
        )
        response = self.client.get(reverse('recent'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '最近のスキャン')
        self.assertContains(response, 'アプリ')
        self.assertContains(response, 'スキャン日時')
        self.assertContains(response, '表示件数')
        self.assertContains(response, '前へ')
        self.assertContains(response, '次へ')


def _create_android_scan_fixture():
    """Minimal DB rows to render Android static analysis dashboard."""
    RecentScansDB.objects.create(
        MD5=TEST_APK_MD5,
        FILE_NAME='test.apk',
        SCAN_TYPE='apk',
        ANALYZER='static_analyzer_android',
        APP_NAME='Test App',
        PACKAGE_NAME='com.test.app',
    )
    StaticAnalyzerAndroid.objects.create(
        MD5=TEST_APK_MD5,
        FILE_NAME='test.apk',
        APP_NAME='Test App',
        APP_TYPE='apk',
        SIZE='1.0MB',
        SHA1='b' * 40,
        SHA256='c' * 64,
        PACKAGE_NAME='com.test.app',
        MAIN_ACTIVITY='com.test.app.MainActivity',
        TARGET_SDK='34',
        MIN_SDK='21',
        MAX_SDK='34',
        VERSION_NAME='1.0',
        VERSION_CODE='1',
        TRACKERS='{"detected_trackers": 0, "total_trackers": 0}',
        EXPORTED_COUNT=(
            '{"exported_activities": 0, "exported_services": 0, '
            '"exported_receivers": 0, "exported_providers": 0}'
        ),
        PLAYSTORE_DETAILS=(
            "{'title': 'Test App Store Title', 'score': 4.5, "
            "'installs': '1,000+', 'price': 'Free', "
            "'androidVersionText': '5.0', 'genre': 'Tools', "
            "'url': 'https://play.google.com/store/apps/details?id=com.test.app', "
            "'developer': 'Dev Co', 'developerId': 'dev1', "
            "'developerAddress': 'Addr', "
            "'developerWebsite': 'https://example.com', "
            "'developerEmail': 'dev@example.com', "
            "'released': 'Jan 1, 2020', "
            "'privacyPolicy': 'https://example.com/privacy', "
            "'description': 'Store listing text'}"
        ),
        BROWSABLE_ACTIVITIES=(
            "{'com.test.app.Browser': {"
            "'schemes': ['https'], 'hosts': ['example.com'], "
            "'ports': ['443'], 'mime_types': ['text/html'], "
            "'paths': ['/app'], 'path_prefixs': ['/p'], "
            "'path_patterns': ['/x/.*']}}"
        ),
        ACTIVITIES='[]',
        SERVICES='[]',
        RECEIVERS='[]',
        PROVIDERS='[]',
        CODE_ANALYSIS='{}',
        MANIFEST_ANALYSIS='[]',
        CERTIFICATE_ANALYSIS='{}',
        NETWORK_SECURITY=(
            "{'network_summary': {'high': 1, 'warning': 0, "
            "'info': 0, 'secure': 0}, "
            "'network_findings': [{'scope': ['*'], "
            "'severity': 'high', 'description': 'test'}]}"
        ),
        PERMISSIONS=(
            "{'android.permission.CAMERA': {'status': 'dangerous', "
            "'info': 'camera', 'description': 'test'}, "
            "'android.permission.INTERNET': {'status': 'normal', "
            "'info': 'network', 'description': 'test'}}"
        ),
        MALWARE_PERMISSIONS='{}',
        BINARY_ANALYSIS='[]',
        FILE_ANALYSIS='[]',
        ANDROID_API=(
            "{'api_test': {'metadata': {'description': 'test api'}, "
            "'files': {'a.java': '1'}}}"
        ),
        NIAP_ANALYSIS='{}',
        PERMISSION_MAPPING='{}',
        URLS='[]',
        DOMAINS=(
            "{'example.com': {'bad': 'no', 'geolocation': {"
            "'ip': '1.1.1.1', 'country_long': 'Test', "
            "'region': 'R', 'city': 'C', "
            "'latitude': '0', 'longitude': '0'}}}"
        ),
        EMAILS='[]',
        STRINGS='{}',
        FIREBASE_URLS='[]',
        FILES='[]',
        APKID=(
            "{'classes.dex': {"
            "'anti_vm': ['Build.FINGERPRINT'], "
            "'anti_disassembly': ['illegal class name'], "
            "'anti_debug': ['Debug.isDebuggerConnected'], "
            "'compiler': ['dx'], "
            "'abnormal': ['non-ascii class name'], "
            "'obfuscator': ['unreadable field names'], "
            "'protector': ['DexGuard'], "
            "'packer': ['Bangcle'], "
            "'dropper': ['dummy dropper'], "
            "'manipulator': ['dexmerge']}}"
        ),
        QUARK=(
            "{'00019': {'metadata': {"
            "'description': 'test behaviour', "
            "'label': ["
            "'accessibility service', 'account', 'accounts', 'admin', "
            "'applications', 'calendar', 'calllog', 'camera', "
            "'collection', 'command', 'connection', 'contact', "
            "'control', 'dexClassLoader', 'evasion', 'exec', "
            "'file', 'http', 'location', 'lock', "
            "'network', 'notification', 'packer', 'permission', "
            "'phone', 'pin', 'power manager', 'privacy', "
            "'record', 'reflection', 'screen', 'sms', "
            "'so', 'socket', 'telephony', 'wifi'"
            "]}, 'files': {'a.java': '1'}}}"
        ),
        SECRETS='[]',
        SBOM='{}',
    )


@override_settings(
    DISABLE_AUTHENTICATION='1',
)
class AndroidStaticAnalysisI18nTests(TestCase):
    """Android static analysis dashboard language switching."""

    def setUp(self):
        self.client = Client()
        _create_android_scan_fixture()
        self.url = reverse('static_analyzer', kwargs={'checksum': TEST_APK_MD5})

    def test_android_static_analysis_default_english(self):
        """Dashboard labels are English by default."""
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'APP SCORES')
        self.assertContains(response, 'FILE INFORMATION')
        self.assertContains(response, 'SCAN OPTIONS')
        self.assertContains(response, 'DECOMPILED CODE')
        self.assertContains(response, 'Information')
        self.assertContains(response, 'CODE MAPPINGS')
        self.assertContains(response, 'SHARED OBJECT')
        self.assertContains(response, 'STACK CANARY')
        self.assertContains(response, 'badge bg-danger">high')
        self.assertContains(response, 'text-danger">HIGH')
        self.assertContains(response, 'badge bg-danger">dangerous')
        self.assertContains(response, 'badge bg-info">normal')
        self.assertContains(response, 'Show Files')
        self.assertContains(response, 'Latitude')
        self.assertContains(response, 'Google Map')
        self.assertContains(response, 'Anti-VM Code')
        self.assertContains(response, 'Packer Found')
        self.assertContains(response, 'badge bg-warning">reflection')
        self.assertContains(response, 'badge bg-warning">wifi')
        self.assertContains(response, 'Android Version Support')
        self.assertContains(response, 'Privacy link')
        self.assertContains(response, 'Schemes')
        self.assertContains(response, 'Path Prefixes')

    def test_android_static_analysis_japanese_after_set_language(self):
        """Dashboard is translated after language switch."""
        self.client.post(
            reverse('set_language'),
            {'language': 'ja', 'next': self.url},
        )
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'アプリスコア')
        self.assertContains(response, 'ファイル情報')
        self.assertContains(response, 'スキャンオプション')
        self.assertContains(response, '逆コンパイルコード')
        self.assertContains(response, '署名証明書')
        self.assertContains(response, '動的解析を開始')
        self.assertContains(response, 'ネットワークセキュリティ')
        self.assertContains(response, 'コード解析')
        self.assertContains(response, '情報収集')
        self.assertContains(response, 'ハードコードされたシークレット')
        self.assertContains(response, 'アクティビティ')
        self.assertContains(response, '外部公開サービス')
        self.assertContains(response, '検索:')
        self.assertContains(response, '_TOTAL_ 件中 _START_～_END_ 件を表示')
        self.assertContains(response, '一致するデータがありません')
        self.assertContains(response, '_MENU_ 件表示')
        self.assertContains(response, "_: '件'")
        self.assertContains(response, 'コードマッピング')
        self.assertContains(response, '共有オブジェクト')
        self.assertContains(response, 'STACK CANARY')
        self.assertContains(response, 'シンボル除去')
        self.assertContains(response, '重大度')
        self.assertContains(response, '指摘')
        self.assertContains(response, '状態')
        self.assertContains(response, 'badge bg-danger">高')
        self.assertContains(response, 'text-danger">高')
        self.assertContains(response, 'text-success">安全')
        self.assertContains(response, '抑制済み')
        self.assertContains(response, 'badge bg-danger">危険')
        self.assertContains(response, 'badge bg-info">通常')
        self.assertContains(response, 'ファイルを表示')
        self.assertContains(response, '緯度')
        self.assertContains(response, 'Google マップ')
        self.assertContains(response, '都市')
        self.assertContains(response, 'アンチVMコード')
        self.assertContains(response, 'アンチ逆アセンブルコード')
        self.assertContains(response, 'アンチデバッグコード')
        self.assertContains(response, 'コンパイラ')
        self.assertContains(response, '異常なコード')
        self.assertContains(response, '難読化')
        self.assertContains(response, 'プロテクター')
        self.assertContains(response, 'パッカー検出')
        self.assertContains(response, 'ドロッパー検出')
        self.assertContains(response, 'マニピュレーター検出')
        self.assertContains(response, 'ユーザー補助サービス')
        self.assertContains(response, 'デバイス管理者')
        self.assertContains(response, '通話履歴')
        self.assertContains(response, 'リフレクション')
        self.assertContains(response, 'DexClassLoader')
        self.assertContains(response, '電源管理')
        self.assertContains(response, 'badge bg-warning">録音')
        self.assertContains(response, 'badge bg-warning">Wi-Fi')
        self.assertContains(response, 'badge bg-warning">SMS')
        self.assertContains(response, 'badge bg-warning">テレフォニー')
        self.assertContains(response, 'badge bg-warning">パッカー')
        self.assertContains(response, '対応 Android バージョン')
        self.assertContains(response, 'インストール数')
        self.assertContains(response, 'プライバシーポリシー')
        self.assertContains(response, 'スキーム')
        self.assertContains(response, 'パス接頭辞')
        self.assertContains(response, 'MIME タイプ')


class DynamicAnalyzerChromeI18nTests(TestCase):
    """Dynamic Analyzer dashboard chrome translations."""

    def _render(self, language):
        translation.activate(language)
        try:
            return render_to_string(
                'dynamic_analysis/android/dynamic_analyzer.html',
                {
                    'package': 'com.test.app',
                    'hash': TEST_APK_MD5,
                    'android_version': 11,
                    'activities': ['com.test.app.MainActivity'],
                    'exported_activities': ['com.test.app.Exported'],
                    'deeplinks': {},
                },
            )
        finally:
            translation.deactivate()

    def test_dynamic_analyzer_chrome_default_english(self):
        """Toolbar labels are English by default."""
        html = self._render('en')
        self.assertIn('Show Screen', html)
        self.assertIn('Take a Screenshot', html)
        self.assertIn('Generate Report', html)
        self.assertIn('Default Frida Scripts', html)
        self.assertIn('Spawn & Inject', html)

    def test_dynamic_analyzer_chrome_japanese(self):
        """Toolbar labels are translated after language switch."""
        html = self._render('ja')
        self.assertIn('画面を表示', html)
        self.assertIn('スクリーンショット', html)
        self.assertIn('レポートを生成', html)
        self.assertIn('標準 Frida スクリプト', html)
        self.assertIn('SSL ピン留め回避', html)
        self.assertIn('Spawn して注入', html)
        self.assertIn('アクティビティを開始', html)
        self.assertIn('data-streaming="0"', html)
        self.assertNotIn('Show Screen', html)


class DynamicReportChromeI18nTests(TestCase):
    """Dynamic Analysis report chrome translations."""

    def _render(self, language):
        translation.activate(language)
        try:
            return render_to_string(
                'dynamic_analysis/android/dynamic_report.html',
                {
                    'package': 'com.test.app',
                    'hash': TEST_APK_MD5,
                    'apimon': {
                        'Crypto': [{
                            'icon': 'fa fa-lock',
                            'class': 'javax.crypto.Cipher',
                            'method': 'doFinal',
                            'arguments': '[]',
                            'calledFrom': 'com.test.app.Main',
                        }],
                    },
                    'droidmon': {},
                    'frida_logs': True,
                    'tls_tests': None,
                    'exported_activity_tester': {},
                    'activity_tester': {},
                    'screenshots': [],
                    'runtime_dependencies': [],
                    'domains': {},
                    'clipboard': [],
                    'urls': [],
                    'emails': [],
                    'trackers': {},
                    'base64_strings': [],
                    'sqlite': [],
                    'xml': [],
                    'others': [],
                },
            )
        finally:
            translation.deactivate()

    def test_dynamic_report_chrome_default_english(self):
        """Report sidebar and section labels are English by default."""
        html = self._render('en')
        self.assertIn('Download / Print Report', html)
        self.assertIn('API Monitor View', html)
        self.assertIn('Runtime Dependencies', html)
        self.assertIn('Clipboard Dump', html)

    def test_dynamic_report_chrome_japanese(self):
        """Report chrome is translated after language switch."""
        html = self._render('ja')
        self.assertIn('ダウンロード / 印刷', html)
        self.assertIn('ランタイム依存関係', html)
        self.assertIn('クリップボードダンプ', html)
        self.assertIn('外部公開アクティビティテスター', html)
        self.assertIn('HTTPTools を起動', html)
        # Finding / check names stay English (Track C)
        self.assertIn('TLS Misconfiguration Test', html)
        self.assertIn('Cleartext Traffic Test', html)
        self.assertIn('Not Tested', html)
        self.assertNotIn('Download / Print Report', html)
        self.assertNotIn('Clipboard Dump', html)
        # DataTables chrome (search / pagination labels)
        self.assertIn('MOBSF_DATATABLES_LANG', html)
        self.assertIn('検索:', html)
        self.assertIn('前へ', html)
        self.assertIn('次へ', html)


class DataTablesI18nTests(TestCase):
    """Shared DataTables language fragment used by analysis reports."""

    def test_datatables_lang_japanese(self):
        translation.activate('ja')
        try:
            html = render_to_string('base/datatables_i18n.html')
        finally:
            translation.deactivate()
        self.assertIn('検索:', html)
        self.assertIn('_TOTAL_ 件中 _START_～_END_ 件を表示', html)
        self.assertIn('前へ', html)
        self.assertIn('次へ', html)
        self.assertIn('_MENU_ 件表示', html)
        self.assertNotIn('Search:', html)
        self.assertNotIn('Previous', html)
