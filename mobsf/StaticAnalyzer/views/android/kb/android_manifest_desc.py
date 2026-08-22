MANIFEST_DESC = {
    'well_known_assetlinks': {
        'title': ('App Link assetlinks.json file not found'
                  '[android:name=%s][android:host=%s]'),
        'level': 'high',
        'description': ('App Link asset verification URL (%s) not found or '
                        'configured incorrectly. (Status Code: %s). '
                        'App Links allow users to redirect from a web '
                        'URL/email to the mobile app. If this file is '
                        'missing or incorrectly configured for the '
                        'App Link host/domain, a malicious app can '
                        'hijack such URLs. This may lead to phishing '
                        'attacks, leak sensitive data in the URI, such '
                        'as PII, OAuth tokens, magic link/password '
                        'reset tokens and more. You must verify the '
                        'App Link domain by hosting the assetlinks.json '
                        'file and enabling verification via '
                        '[android:autoVerify="true"] in the Activity '
                        'intent-filter.'),
        'name': ('App Link assetlinks.json file not found '
                 '[android:name=%s], [android:host=%s]'),
    },
    'clear_text_traffic': {
        'title': ('Clear text traffic is Enabled For App'
                  '[android:usesCleartextTraffic=true]'),
        'level': 'high',
        'description': ('The app intends to use cleartext network traffic,'
                        ' such as cleartext HTTP, FTP stacks, DownloadManager,'
                        ' and MediaPlayer. The default value for'
                        ' apps that target API level 27 or lower is "true". '
                        'Apps that target API level 28 or higher default to'
                        ' "false". The key reason for avoiding cleartext'
                        ' traffic is the lack of confidentiality, '
                        'authenticity, and protections against tampering; '
                        'a network attacker can eavesdrop on transmitted '
                        'data and also modify it without being detected.'),
        'name': ('Clear text traffic is Enabled For App '
                 '[android:usesCleartextTraffic=true]'),
    },
    'direct_boot_aware': {
        'title': 'App is direct-boot aware [android:directBootAware=true]',
        'level': 'info',
        'description': ('This app can run before the user unlocks the device. '
                        'If you\'re using a custom subclass of Application, '
                        'and if any component inside your application is '
                        'direct - boot aware, then your entire custom '
                        'application is considered to be direct - boot aware.'
                        'During Direct Boot, your application can only access'
                        ' the data that is stored'
                        ' in device protected storage.'),
        'name': 'App is direct-boot aware [android:directBootAware=true]',
    },
    'has_network_security': {
        'title': ('App has a Network Security Configuration'
                  '[android:networkSecurityConfig=%s]'),
        'level': 'info',
        'description': ('The Network Security Configuration feature lets apps'
                        ' customize their network security settings in a safe,'
                        ' declarative configuration file without modifying '
                        'app code. These settings can be configured for '
                        'specific domains and for a specific app. '),
        'name': ('App has a Network Security Configuration '
                 '[android:networkSecurityConfig=%s]'),
    },
    'vulnerable_os_version': {
        'title': ('App can be installed on a vulnerable '
                  'unpatched Android version %s, [minSdk=%s]'),
        'level': 'high',
        'description': ('This application can be installed on an older version'
                        ' of android that has multiple unfixed '
                        'vulnerabilities. These devices won\'t receive '
                        'reasonable security updates from Google. '
                        'Support an Android version => 10, API 29 '
                        'to receive reasonable security updates.'),
        'name': ('App can be installed on a vulnerable '
                 'unpatched Android version %s, [minSdk=%s]'),
    },
    'vulnerable_os_version2': {
        'title': ('App can be installed on a vulnerable Android version %s,'
                  ' minSdk=%s]'),
        'level': 'warning',
        'description': ('This application can be installed on an older version'
                        ' of android that has multiple vulnerabilities. '
                        'Support an Android version => 10, API 29 '
                        'to receive reasonable security updates.'),
        'name': ('App can be installed on a vulnerable Android version'
                 ' %s, [minSdk=%s]'),
    },
    'app_is_debuggable': {
        'title': 'Debug Enabled For App [android:debuggable=true]',
        'level': 'high',
        'description': ('Debugging was enabled on the app which makes it '
                        'easier for reverse engineers to hook a debugger to'
                        ' it. This allows dumping a stack trace and accessing'
                        ' debugging helper classes.'),
        'name': 'Debug Enabled For App [android:debuggable=true]',
    },
    'app_allowbackup': {
        'title': ('Application Data can be Backed up [android:allowBackup=true]'),
        'level': 'warning',
        'description': ('This flag allows anyone to backup your application'
                        ' data via adb. It allows users who have enabled USB'
                        ' debugging to copy application data off of the'
                        ' device.'),
        'name': 'Application Data can be Backed up [android:allowBackup=true]',
    },
    'allowbackup_not_set': {
        'title': ('Application Data can be Backed up [android:allowBackup]'
                  ' flag is missing.'),
        'level': 'warning',
        'description': ('The flag [android:allowBackup] should be set to false'
                        '. By default it is set to true and allows anyone to '
                        'backup your application data via adb. It allows users'
                        ' who have enabled USB debugging to copy application '
                        'data off of the device.'),
        'name': ('Application Data can be Backed up [android:allowBackup] flag'
                 ' is missing.'),
    },
    'app_in_test_mode': {
        'title': 'Application is in Test Mode [android:testOnly=true]',
        'level': 'high',
        'description': ('It may expose functionality or data outside of itself'
                        ' that would cause a security hole.'),
        'name': 'Application is in Test Mode [android:testOnly=true]',
    },
    'task_affinity_set': {
        'title': 'TaskAffinity is set for activity (%s)',
        'level': 'warning',
        'description': ('If taskAffinity is set, then other application'
                        ' could read the Intents sent to Activities '
                        'belonging to another task. Always use the default'
                        ' setting keeping the affinity as the package name'
                        ' in order to prevent sensitive information inside'
                        ' sent or received Intents from being read by '
                        'another application.'),
        'name': 'TaskAffinity is set for Activity (%s)',
    },
    'non_standard_launchmode': {
        'title': 'Launch Mode of activity (%s) is not standard.',
        'level': 'warning',
        'description': ('An Activity should not be having the launch mode'
                        ' attribute set to "singleTask/singleInstance" as '
                        'it becomes root Activity and it is possible for'
                        ' other applications to read the contents of the'
                        ' calling Intent. So it is required to use the'
                        ' "standard" launch mode attribute when sensitive'
                        ' information is included in an Intent.'),
        'name': 'Launch Mode of activity (%s) is not standard.',
    },
    'task_hijacking': {
        'title': ('Activity (%s) is vulnerable to Android '
                  'Task Hijacking/StrandHogg.'),
        'level': 'high',
        'description': ('An Activity should not be having the launch mode '
                        'attribute set to "singleTask". It is then '
                        'possible for other applications to place a '
                        'malicious activity on top of the activity stack '
                        'resulting in Task Hijacking/StrandHogg 1.0 '
                        'vulnerability. This makes the application an easy '
                        'target for phishing attacks. The vulnerability can '
                        'be remediated by setting the launch mode attribute '
                        'to "singleInstance" or by setting an empty '
                        'taskAffinity (taskAffinity="") attribute. You can '
                        'also update the target SDK version (%s) of the '
                        'app to 28 or higher to fix this issue at '
                        'platform level.'),
        'name': ('Activity (%s) is vulnerable to Android '
                 'Task Hijacking/StrandHogg.'),
    },
    'task_hijacking2': {
        'title': 'Activity (%s) is vulnerable to StrandHogg 2.0',
        'level': 'high',
        'description': ('Activity is found to be vulnerable to '
                        'StrandHogg 2.0 task hijacking vulnerability. '
                        'When vulnerable, it is possible for other '
                        'applications to place a malicious activity '
                        'on top of the activity stack of the vulnerable '
                        'application. This makes the application an easy '
                        'target for phishing attacks. The vulnerability can '
                        'be remediated by setting the launch mode attribute '
                        'to "singleInstance" and by setting an empty '
                        'taskAffinity (taskAffinity=""). You can also update '
                        'the target SDK version (%s) of the app '
                        'to 29 or higher to fix this issue at '
                        'platform level.'),
        'name': 'Activity (%s) is vulnerable to StrandHogg 2.0',
    },
    'custom_permission_dangerous': {
        'title': ('Custom Permission with dangerous protectionLevel'
                  ' (%s) [android:protectionLevel="dangerous"]'),
        'level': 'warning',
        'description': ('The app defines a custom permission (%s) with'
                        ' protectionLevel="dangerous". Other apps can request'
                        ' this permission at install or runtime, including'
                        ' apps signed with a different certificate. Prefer'
                        ' signature protection unless a dangerous level is'
                        ' required. (JSSEC 5.2.2.2)'),
        'name': ('Custom Permission with dangerous protectionLevel'
                 ' (%s) [android:protectionLevel="dangerous"]'),
    },
    'custom_permission_normal': {
        'title': ('Custom Permission with normal protectionLevel'
                  ' (%s) [android:protectionLevel="normal"]'),
        'level': 'info',
        'description': ('The app defines a custom permission (%s) with'
                        ' protectionLevel="normal" (Android\'s default when'
                        ' protectionLevel is omitted). Any app can obtain'
                        ' this permission by declaring uses-permission, so'
                        ' it cannot protect components from malware.'
                        ' Inter-app use also depends on install order and'
                        ' can break availability. Prefer signature'
                        ' protection for in-house IPC. (JSSEC 5.2.2.5)'),
        'name': ('Custom Permission with normal protectionLevel'
                 ' (%s) [android:protectionLevel="normal"]'),
    },
    'custom_permission_naming': {
        'title': ('Custom Permission name does not extend package name'
                  ' (%s) [expected prefix: %s.]'),
        'level': 'info',
        'description': ('The app defines a custom permission (%s) whose name'
                        ' does not start with the application package (%s).'
                        ' When multiple apps define the same permission name,'
                        ' the protectionLevel of the app installed first'
                        ' wins, which can disable signature protection or'
                        ' cause unintended behavior. Prefer names such as'
                        ' (package).permission.(id). (JSSEC 5.2.2.6)'),
        'name': ('Custom Permission name does not extend package name'
                 ' (%s) [expected prefix: %s.]'),
    },
    'custom_permission_signature_not_enforced': {
        'title': ('Custom signature Permission defined but not enforced'
                  ' on any component (%s)'),
        'level': 'warning',
        'description': ('The app defines a custom permission (%s) with'
                        ' signature or signatureOrSystem protectionLevel,'
                        ' but no component (or application) declares'
                        ' android:permission with that name. Signature'
                        ' permissions should be defined only by the'
                        ' provider-side app that protects a component;'
                        ' defining them on a user-side app can make the'
                        ' permission undefined after uninstall and break'
                        ' other apps. (JSSEC 5.2.2.3)'),
        'name': ('Custom signature Permission defined but not enforced'
                 ' on any component (%s)'),
    },
    'account_authenticator_service_not_private': {
        'title': ('Account Authenticator Service is not private (%s)'
                  ' [android:exported is not false]'),
        'level': 'warning',
        'description': ('The app declares a Service that provides an Account'
                        ' Manager authenticator (%s), but it is not a'
                        ' private Service (android:exported must be'
                        ' explicitly set to false). This Service is intended'
                        ' for use only by Account Manager; other'
                        ' applications must not bind to it. Account Manager'
                        ' runs with system privilege and can access a'
                        ' private Service. (JSSEC 5.3.2.1)'),
        'name': ('Account Authenticator Service is not private (%s)'
                 ' [android:exported is not false]'),
    },
    'account_authenticator_login_not_public': {
        'title': ('Account Authenticator login Activity is not public (%s)'
                  ' [android:exported is not true]'),
        'level': 'warning',
        'description': ('The app declares an Account Manager authenticator'
                        ' and a dialog-themed Activity (%s) that is likely'
                        ' the login screen, but android:exported is not true.'
                        ' Account Manager must be able to launch the login'
                        ' Activity from user applications that may use a'
                        ' different signing key, so the login Activity must be'
                        ' a public Activity. Treat input as untrusted.'
                        ' (JSSEC 5.3.2.3)'),
        'name': ('Account Authenticator login Activity is not public (%s)'
                 ' [android:exported is not true]'),
    },
    'private_activity_with_intent_filter': {
        'title': ('Private Activity declares an intent-filter (%s)'
                  ' [android:exported="false"]'),
        'level': 'warning',
        'description': ('The app declares a private Activity (%s) with'
                        ' android:exported="false" but also defines an'
                        ' intent-filter. Due to how intent filters work, an'
                        ' implicit Intent meant for this Activity may'
                        ' unintentionally start another Activity. Private'
                        ' in-app Activities should use explicit Intents and'
                        ' must not declare intent-filters. (JSSEC 4.1.2.1)'),
        'name': ('Private Activity declares an intent-filter (%s)'
                 ' [android:exported="false"]'),
    },
    'private_receiver_with_intent_filter': {
        'title': ('Private Broadcast Receiver declares an intent-filter (%s)'
                  ' [android:exported="false"]'),
        'level': 'warning',
        'description': ('The app declares a private Broadcast Receiver (%s)'
                        ' with android:exported="false" but also defines an'
                        ' intent-filter. Due to how intent filters work, an'
                        ' implicit Broadcast meant for this Receiver may be'
                        ' delivered to a public Receiver in another'
                        ' application with a matching filter. Private'
                        ' in-app Receivers should use explicit Intents and'
                        ' must not declare intent-filters. (JSSEC 4.2.2.1)'),
        'name': ('Private Broadcast Receiver declares an intent-filter (%s)'
                 ' [android:exported="false"]'),
    },
    'private_service_with_intent_filter': {
        'title': ('Private Service declares an intent-filter (%s)'
                  ' [android:exported="false"]'),
        'level': 'warning',
        'description': ('The app declares a private Service (%s) with'
                        ' android:exported="false" but also defines an'
                        ' intent-filter. Due to how intent filters work, an'
                        ' implicit Intent meant for this Service may start a'
                        ' public Service in another application with a'
                        ' matching filter. Private in-app Services should'
                        ' use explicit Intents and must not declare'
                        ' intent-filters. Account Authenticator Services'
                        ' are excluded. (JSSEC 4.4.2.1)'),
        'name': ('Private Service declares an intent-filter (%s)'
                 ' [android:exported="false"]'),
    },
    'private_provider_with_intent_filter': {
        'title': ('Private Content Provider declares an intent-filter (%s)'
                  ' [android:exported="false"]'),
        'level': 'warning',
        'description': ('The app declares a private Content Provider (%s)'
                        ' with android:exported="false" but also defines an'
                        ' intent-filter. Content Providers are normally'
                        ' addressed by authority URI; intent-filters are'
                        ' unusual and can cause unexpected resolution'
                        ' behavior. Private in-app Content Providers should'
                        ' be accessed by explicit content:// URIs and'
                        ' must not declare intent-filters.'
                        ' (JSSEC 4.3.2.1)'),
        'name': ('Private Content Provider declares an intent-filter (%s)'
                 ' [android:exported="false"]'),
    },
    'component_exported_unspecified': {
        'title': ('%s (%s) does not explicitly set android:exported'),
        'level': 'info',
        'description': ('The %s %s omits android:exported. JSSEC requires'
                        ' explicitly setting exported to true or false'
                        ' instead of relying on platform defaults, which'
                        ' can differ by Android version and component type.'
                        ' For components without an intent-filter, declare'
                        ' android:exported="false" when the component is'
                        ' private. (JSSEC 4.1.3.1)'),
        'name': ('%s (%s) does not explicitly set android:exported'),
    },
    'improper_provider_permission': {
        'title': 'Improper Content Provider Permissions [%s]',
        'level': 'warning',
        'description': ('A content provider permission was set to allows'
                        ' access from any other app on the device. '
                        'Content providers may contain sensitive '
                        'information about an app and therefore '
                        'should not be shared.'),
        'name': 'Improper Content Provider Permissions',
    },
    'dialer_code_found': {
        'title': ('Dailer Code: %s Found'
                  ' [android:scheme="android_secret_code"]'),
        'level': 'warning',
        'description': ('A secret code was found in the manifest. These codes,'
                        ' when entered into the dialer grant access to hidden'
                        ' content that may contain sensitive information.'),
        'name': ('Dailer Code: %s Found.'
                 ' [android:scheme="android_secret_code"]'),
    },
    'sms_receiver_port_found': {
        'title': 'Data SMS Receiver Set on Port: %s Found [android:port]',
        'level': 'warning',
        'description': ('A binary SMS receiver is configured to listen on a'
                        ' port. Binary SMS messages sent to a device are '
                        'processed by the application in whichever way the'
                        ' developer choses. The data in this SMS should be'
                        ' properly validated by the application. Furthermore,'
                        ' the application should assume that the SMS being'
                        ' received is from an untrusted source.'),
        'name': 'Data SMS Receiver Set on Port: %s Found. [android:port]',
    },
    'high_intent_priority_found': {
        'title': 'High Intent Priority (%s) - {%s} Hit(s) [android:priority]',
        'level': 'warning',
        'description': ('By setting an intent priority higher than another'
                        ' intent, the app effectively overrides '
                        'other requests.'),
        'name': 'High Intent Priority (%s) - {%s} Hit(s) [android:priority]',
    },
    'high_action_priority_found': {
        'title': 'High Action Priority (%s)[android:priority] ',
        'level': 'warning',
        'description': ('By setting an action priority higher than'
                        ' another action, the app effectively '
                        'overrides other requests.'),
        'name': 'High Action Priority (%s). [android:priority]',
    },
    'exported_protected_permission_signature': {
        'title': ('%s (%s) is Protected by a permission.'
                  '%s [android:exported=true]'),
        'level': 'info',
        'description': ('A%s %s is found to be exported, but'
                        ' is protected by permission.'),
        'name': ('%s %s is Protected by a permission.'
                 ' [%s] [android:exported=true]'),
    },
    'exported_protected_permission_normal': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  '%s [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission. However, the protection level of the'
                        '  permission is set to normal. This means that a '
                        'malicious application can request and obtain'
                        ' the permission and interact with the component.'
                        ' If it was set to signature, only applications '
                        'signed with the same certificate could obtain '
                        'the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of'
                 ' the permission should be checked.'
                 ' [%s] [android:exported=true]'),
    },
    'exported_protected_permission_dangerous': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  ' %s [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a'
                        ' permission. However, the protection level of the'
                        ' permission is set to dangerous. This means that a'
                        ' malicious application can request and obtain the'
                        ' permission and interact with the component. If it'
                        ' was set to signature, only applications signed with'
                        ' the same certificate could obtain the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of'
                 ' the permission should be checked.'
                 ' [%s] [android:exported=true]'),
    },
    'exported_protected_permission_signatureorsystem': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  ' %s [android:exported=true]'),
        'level': 'info',
        'description': ('A%s %s is found to be exported, but is protected by'
                        ' a permission. However, the protection level of the'
                        ' permission is set to signatureOrSystem. It is '
                        'recommended that signature level is used instead. '
                        'Signature level should suffice for most purposes, '
                        'and does not depend on where the applications are '
                        'installed on the device.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of'
                 ' the permission should be checked.'
                 ' [%s] [android:exported=true]'),
    },
    'exported_protected_permission_not_defined': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  ' %s [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission which is not defined in the analysed '
                        'application. As a result, the protection level of the'
                        ' permission should be checked where it is defined. If'
                        ' it is set to normal or dangerous, a malicious '
                        'application can request and obtain the permission and'
                        ' interact with the component. If it is set to '
                        'signature, only applications signed with the same '
                        'certificate can obtain the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level '
                 'of the permission should be '
                 'checked. [%s] [android:exported=true]'),
    },
    'exported_protected_permission_normal_app_level': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the '
                  'permission should be checked. %s [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device.  It is protected by a '
                        'permission at the application level. However, the'
                        ' protection level of the permission is set to normal.'
                        ' This means that a malicious application can request '
                        'and obtain the permission and interact with the '
                        'component. If it was set to signature, only '
                        'applications signed with the same certificate '
                        'could obtain the permission.'),
        'name': ('%s %s is Protected by a permission at the application level,'
                 ' but the protection level of the permission should be '
                 'checked. [%s] [android:exported=true]'),
    },
    'exported_protected_permission_dangerous_app_level': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the '
                  'permission should be checked.'
                  ' %s [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission at the application level. However, the '
                        'protection level of the permission is set to '
                        'dangerous. This means that a malicious application '
                        'can request and obtain the permission and interact '
                        'with the component. If it was set to signature, '
                        'only applications signed with the same certificate'
                        ' could obtain the permission.'),
        'name': ('%s %s is Protected by a permission'
                 ' at the application level, but'
                 ' the protection level of the permission should be '
                 'checked. [%s] [android:exported=true]'),
    },
    'exported_protected_permission': {
        'title': ('%s (%s)  Protected by a permission at'
                  ' the application level. %s [android:exported=true]'),
        'level': 'info',
        'description': ('A%s %s is found to be exported, but is protected by'
                        ' a permission at the application level.'),
        'name': ('%s %s Protected by a permission at the application level.'
                 ' [%s] [android:exported=true]'),
    },
    'exported_protected_permission_signatureorsystem_app_level': {
        'title': ('%s (%s) is Protected by a permission at '
                  'the application level, but the protection level of the '
                  'permission should be checked.'
                  ' %s [android:exported=true]'),
        'level': 'info',
        'description': ('A%s %s is found to be exported, but is protected '
                        'by a permission at the application level. However,'
                        ' the protection level of the permission is set to'
                        ' signatureOrSystem. It is recommended that '
                        'signature level is used instead. Signature level'
                        ' should suffice for most purposes, and does not '
                        'depend on where the applications are installed'
                        ' on the device.'),
        'name': ('%s %s is Protected by a permission'
                 ' at the application level, but'
                 ' the protection level of the permission should be checked.'
                 ' [%s] [android:exported=true]'),
    },
    'exported_protected_permission_app_level': {
        'title': ('%s (%s) is Protected by a permission'
                  ' at the application, but the protection level of the '
                  'permission should be checked.'
                  ' %s [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on '
                        'the device therefore leaving it accessible to any'
                        ' other application on the device. It is protected'
                        ' by a permission at the application level which is'
                        ' not defined in the analysed application. As a'
                        ' result, the protection level of the permission'
                        ' should be checked where it is defined. If it is'
                        ' set to normal or dangerous, a malicious application'
                        ' can request and obtain the permission and interact'
                        ' with the component. If it is set to signature, only'
                        ' applications signed with the same certificate can'
                        ' obtain the permission.'),
        'name': ('%s %s is Protected by a permission'
                 ' at the application, but the'
                 ' protection level of the permission should be checked.'
                 ' [%s] [android:exported=true]'),
    },
    'explicitly_exported': {
        'title': ('%s (%s) is not Protected.'
                  ' [android:exported=true]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device.'),
        'name': '%s %s is not Protected. [android:exported=true]',
    },
    'exported_intent_filter_exists': {
        'title': ('%s (%s) is not Protected.'
                  ' An intent-filter exists.'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other '
                        'application on the device. The presence of '
                        'intent-filter indicates that the %s'
                        ' is explicitly exported.'),
        'name': '%s %s is not Protected.An intent-filter exists.',
    },
    'exported_provider': {
        'title': ('%s (%s) is not Protected. '
                  '[Content Provider, targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps'
                        ' on the device therefore leaving it accessible '
                        'to any other application on the device. It is '
                        'a Content Provider that targets an API level '
                        'under 17, which makes it exported by default,'
                        ' regardless of the API level of the system '
                        'that the application runs on.'),
        'name': ('%s %s is not Protected.'
                 ' [Content Provider, targetSdkVersion < 17]'),
    },
    'exported_provider_2': {
        'title': ('%s (%s) would not be Protected if the'
                  ' application ran on a device where the the API level was'
                  ' less than 17. [Content Provider, '
                  'targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider(%s %s) would be exported if the'
                        ' application ran on a device where the the API level '
                        'was less than 17. In that situation, it would be '
                        'shared with other apps on the device therefore '
                        'leaving it accessible to any other application '
                        'on the device.'),
        'name': ('%s %s would not be Protected if'
                 ' the application ran on a device'
                 ' where the the API level was less than 17.'
                 ' [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_normal': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission. However, the protection level of the'
                        ' permission is set to normal. This means that a '
                        'malicious application can request and obtain '
                        'the permission and interact with the component. '
                        'If it was set to signature, only applications signed '
                        'with the same certificate could obtain '
                        'the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level'
                 ' of the permission should be checked.'
                 ' [%s] [Content Provider,'
                 ' targetSdkVersion < 17]'),
    },
    'exported_provider_danger': {
        'title': ('%s (%s) is Protected by a permission, '
                  'but the protection level of the permission should be '
                  'checked. %s [Content Provider, '
                  'targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission. However, the protection level of the '
                        'permission is set to dangerous. This means that a '
                        'malicious application can request and obtain the '
                        'permission and interact with the component. If it'
                        ' was set to signature, only applications signed with'
                        ' the same certificate could obtain '
                        'the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of '
                 'the permission should be checked. [%s] [Content Provider, '
                 'targetSdkVersion < 17]'),
    },
    'exported_provider_signature': {
        'title': ('%s (%s) is Protected by a permission.'
                  ' %s [Content Provider, targetSdkVersion < 17]'),
        'level': 'info',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is '
                        'protected by permission.'),
        'name': ('%s %s is Protected by a permission. [%s] [Content Provider, '
                 'targetSdkVersion < 17]'),
    },
    'exported_provider_signatureorsystem': {
        'title': ('%s (%s) is Protected by a permission,'
                  ' but the protection level of the permission should be '
                  'checked. %s [Content Provider, '
                  'targetSdkVersion < 17]'),
        'level': 'info',
        'description': ('A%s %s is found to be exported, but is protected by'
                        ' a permission. However, the protection level of the'
                        ' permission is set to signatureOrSystem. It is'
                        ' recommended that signature level is used instead.'
                        ' Signature level should suffice for most purposes,'
                        ' and does not depend on where the applications are'
                        ' installed on the device.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of '
                 'the permission should be checked. [%s] [Content Provider, '
                 'targetSdkVersion < 17]'),
    },
    'exported_provider_unknown': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the '
                        'device therefore leaving it accessible to any other '
                        'application on the device. It is protected by a '
                        'permission which is not defined in the analysed '
                        'application. As a result, the protection level of the'
                        ' permission should be checked where it is defined. If'
                        ' it is set to normal or dangerous, a malicious '
                        'application can request and obtain the permission and'
                        ' interact with the component. If it is set to '
                        'signature, only applications signed with the same '
                        'certificate can obtain the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of'
                 ' the permission should be checked. [%s] [Content Provider,'
                 ' targetSdkVersion < 17]'),
    },
    'exported_provider_normal_app': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the'
                  ' permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a'
                        ' permission at the application level. However, the'
                        ' protection level of the permission is set to normal.'
                        ' This means that a malicious application can request'
                        ' and obtain the permission and interact with the'
                        ' component. If it was set to signature, only '
                        'applications signed with the same certificate could'
                        ' obtain the permission.'),
        'name': ('%s %s is Protected by a permission'
                 ' at the application level, but'
                 ' the protection level of the permission should be checked.'
                 ' [%s] [Content Provider, targetSdkVersion < 17]'),
    },
    'exported_provider_danger_appl': {
        'title': ('%s (%s) is Protected by a permission at '
                  'the application level, but the protection level of the '
                  'permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission at the application level. However, the '
                        'protection level of the permission is set to '
                        'dangerous. This means that a malicious application'
                        ' can request and obtain the permission and interact'
                        ' with the component. If it was set to signature, '
                        'only applications signed with the same certificate'
                        ' could obtain the permission.'),
        'name': ('%s %s is Protected by a permission'
                 ' at the application level, but'
                 ' the protection level of the permission should be checked.'
                 '[%s] [Content Provider, targetSdkVersion < 17]'),
    },
    'exported_provider_signature_appl': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level. %s [Content Provider,'
                  ' targetSdkVersion < 17]'),
        'level': 'info',
        'description': ('A%s %s is found to be shared with other apps on'
                        ' the device therefore leaving it accessible to any'
                        ' other application on the device. It is protected '
                        'by permission at the application level.'),
        'name': ('%s %s is Protected by a permission at the application level.'
                 '[%s] [Content Provider, targetSdkVersion < 17]'),
    },
    'exported_provider_signatureorsystem_app': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the'
                  ' permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion < 17]'),
        'level': 'info',
        'description': ('A%s %s is found to be exported, but is protected by'
                        ' a permission at the application level. However, the'
                        ' protection level of the permission is set to '
                        'signatureOrSystem. It is recommended that signature '
                        'level is used instead. Signature level should suffice'
                        ' for most purposes, and does not depend on where the'
                        ' applications are installed on the device.'),
        'name': ('%s %s is Protected by a permission'
                 ' at the application level, '
                 'but the protection level of the permission should be '
                 'checked. [%s] [Content Provider, targetSdkVersion < 17]'),
    },
    'exported_provider_unknown_app': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' application level, but the protection level of the '
                  'permission should be checked. %s '
                  '[Content Provider, targetSdkVersion < 17]'),
        'level': 'warning',
        'description': ('A%s %s is found to be shared with other apps on the'
                        ' device therefore leaving it accessible to any other'
                        ' application on the device. It is protected by a '
                        'permission at application level which is not defined'
                        ' in the analysed application. As a result, the '
                        'protection level of the permission should be checked'
                        ' where it is defined. If it is set to normal or '
                        'dangerous, a malicious application can request and'
                        ' obtain the permission and interact with the '
                        'component. If it is set to signature, only '
                        'applications signed with the same certificate '
                        'can obtain the permission.'),
        'name': ('%s %s is Protected by a permission at application level, but'
                 ' the protection level of the permission should be checked.'
                 ' [%s] [Content Provider, targetSdkVersion < 17]'),
    },
    'exported_provider_normal_new': {
        'title': ('%s (%s) is Protected by a permission, '
                  'but the protection level of the permission should be '
                  'checked if the application runs on a device where the '
                  'the API level is less than 17'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider (%s) would be exported if the'
                        ' application ran on a device where the the API level'
                        ' was less than 17. In that situation, it would still'
                        ' be protected by a permission. However, the '
                        'protection level of the permission is set to normal. '
                        'This means that a malicious application could request'
                        ' and obtain the permission and interact with the'
                        ' component. If it was set to signature, only'
                        ' applications signed with the same certificate '
                        'could obtain the permission.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of'
                 ' the permission should be checked if the application runs '
                 'on a device where the the API level is less than 17 '
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_danger_new': {
        'title': ('%s (%s) is Protected by a permission,'
                  ' but the protection level of the permission should be '
                  'checked if the application runs on a device where '
                  'the API level is less than 17. %s '
                  '[Content Provider, targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the the API level'
                        ' was less than 17. In that situation, it would still'
                        ' be protected by a permission. However, the '
                        'protection level of the permission is set to'
                        ' dangerous. This means that a malicious application'
                        ' could request and obtain the permission and interact'
                        ' with the component. If it was set to signature, only'
                        ' applications signed with the same certificate could'
                        ' obtain the permission.'),
        'name': ('%s %s is Protected by a permission'
                 ', but the protection level of'
                 ' the permission should be checked if the application runs on'
                 ' a device where the the API level is less than 17.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_signature_new': {
        'title': ('%s (%s) is Protected by a permission.'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'info',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the the API level'
                        ' was less than 17. Nevertheless, it is protected '
                        'by a permission.'),
        'name': ('%s %s is Protected by a permission.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_signatureorsystem_new': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'info',
        'description': ('The Content Provider(%s) would be exported if the '
                        'application ran on a device where the API level was'
                        ' less than 17. In that situation, it would still '
                        'be protected by a permission. However, the protection'
                        ' level of the permission is set to signatureOrSystem.'
                        ' It is recommended that signature level is used '
                        'instead. Signature level should suffice for most'
                        ' purposes, and does not depend on where the'
                        ' applications are installed on the device.'),
        'name': ('%s %s is Protected by a permission,'
                 ' but the protection level of'
                 ' the permission should be checked.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_unknown_new': {
        'title': ('%s (%s) is Protected by a permission, but'
                  ' the protection level of the permission should be checked'
                  ' if the application runs on a device where the the API '
                  'level is less than 17. %s '
                  '[Content Provider, targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the the API level'
                        ' was less than 17. In that situation, it would still'
                        ' be protected by a permission which is not defined in'
                        ' the analysed application. As a result, the '
                        'protection level of the permission should be '
                        'checked where it is defined. If it is set to normal'
                        ' or dangerous, a malicious application can request'
                        ' and obtain the permission and interact with the '
                        'component. If it is set to signature, only '
                        'applications signed with the same certificate'
                        ' can obtain the permission.'),
        'name': ('%s %s is Protected by a permission, but the'
                 ' protection level of the permission should be'
                 ' checked if the application runs'
                 ' on a device where the the API level is less than 17.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_normal_app_new': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the'
                  ' permission should be checked if the application runs on'
                  ' a device where the the API level is less than 17'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider (%s) would be exported if the'
                        ' application ran on a device where the the API '
                        'level was less than 17. In that situation, it'
                        ' would still be protected by a permission. '
                        'However, the protection level of the permission'
                        ' is set to normal. This means that a malicious'
                        ' application could request and obtain the '
                        'permission and interact with the component. '
                        'If it was set to signature, only applications '
                        'signed with the same certificate could obtain'
                        ' the permission.'),
        'name': ('%s %s is Protected by a permission at the application level '
                 'should be checked, but the protection level of the '
                 'permission if the application runs on a device where'
                 ' the the API level is less than 17.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_danger_app_new': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the'
                  ' permission should be checked if the application runs on'
                  ' a device where the the API level is less than 17.'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the the API '
                        'level was less than 17. In that situation, it'
                        ' would still be protected by a permission. However,'
                        ' the protection level of the permission is set to'
                        ' dangerous. This means that a malicious application'
                        ' could request and obtain the permission and interact'
                        ' with the component. If it was set to signature, only'
                        ' applications signed with the same certificate could'
                        ' obtain the permission.'),
        'name': ('%s %s is Protected by a permission at the application'
                 ' level, but the protection level of the'
                 ' permission should be checked'
                 ' if the application runs on a device where the the API level'
                 ' is less than 17. [%s] '
                 '[Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_signature_app_new': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level. %s '
                  '[Content Provider, targetSdkVersion >= 17]'),
        'level': 'info',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the the API '
                        'level was less than 17. Nevertheless, it is '
                        'protected by a permission.'),
        'name': ('%s %s is Protected by a permission at the application level.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_signatureorsystem_app_new': {
        'title': ('%s (%s) is Protected by a permission at'
                  ' the application level, but the protection level of the'
                  ' permission should be checked.'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'info',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the API level was'
                        ' less than 17. In that situation, it would still be'
                        ' protected by a permission. However, the protection'
                        ' level of the permission is set to signatureOrSystem.'
                        ' It is recommended that signature level is used'
                        ' instead. Signature level should suffice for most'
                        ' purposes, and does not depend on where the '
                        'applications are installed on the device.'),
        'name': ('%s %s is Protected by a permission at the application'
                 ' level but the protection level of the permission'
                 ' should be checked.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
    'exported_provider_unknown_app_new': {
        'title': ('%s (%s) is Protected by a permission at '
                  'the application level, but the protection level of the '
                  'permission should be checked  if the application runs on'
                  ' a device where the the API level is less than 17.'
                  ' %s [Content Provider, targetSdkVersion >= 17]'),
        'level': 'warning',
        'description': ('The Content Provider(%s) would be exported if the'
                        ' application ran on a device where the the API level'
                        ' was less than 17. In that situation, it would still'
                        ' be protected by a permission which is not defined '
                        'in the analysed application. As a result, the'
                        ' protection level of the permission should be checked'
                        ' where it is defined. If it is set to normal or'
                        ' dangerous, a malicious application can request'
                        ' and obtain the permission and interact with the'
                        ' component. If it is set to signature, only '
                        'applications signed with the same certificate'
                        ' can obtain the permission.'),
        'name': ('%s %s is Protected by a permission at the application level,'
                 ' but the protection level of the permission should be'
                 ' checked  if the application runs on a device where the'
                 ' the API level is less than 17.'
                 ' [%s] [Content Provider, targetSdkVersion >= 17]'),
    },
}
