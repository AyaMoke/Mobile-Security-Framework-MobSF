# -*- coding: utf_8 -*-
"""Unit tests for UI internationalization (Phase 1)."""

from django.test import Client, TestCase, override_settings
from django.urls import reverse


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
