"""Manifest-only custom permission guards for Mango's exposure report."""
from dataclasses import dataclass
import re
import xml.etree.ElementTree as ET


ANDROID = '{http://schemas.android.com/apk/res/android}'
EXCLUDED_PREFIXES = ('android.permission.', 'com.google.')
BASE_LEVELS = {0: 'normal', 1: 'dangerous', 2: 'signature', 3: 'signatureOrSystem', 4: 'internal'}
# Android PermissionInfo protection flags. Retain flags instead of discarding
# everything but the base nibble. Future/unrecognized bits stay unresolved.
FLAGS = {
    0x10: 'privileged', 0x20: 'development', 0x40: 'appop', 0x80: 'pre23',
    0x100: 'installer', 0x200: 'verifier', 0x400: 'preinstalled', 0x800: 'setup',
    0x1000: 'instant', 0x2000: 'runtime', 0x4000: 'oem', 0x8000: 'vendorPrivileged',
    0x10000: 'textClassifier', 0x20000: 'wellbeing', 0x40000: 'documenter',
    0x80000: 'configurator', 0x100000: 'incidentReportApprover', 0x200000: 'appPredictor',
    0x400000: 'module', 0x800000: 'companion', 0x1000000: 'retailDemo',
    0x2000000: 'recents', 0x4000000: 'role', 0x8000000: 'knownSigner',
}
FLAG_NAMES = {name.casefold(): bit for bit, name in FLAGS.items()}
FLAG_NAMES.update(system=0x10, runtimeonly=0x2000, systemtextclassifier=0x10000)


@dataclass(frozen=True)
class Protection:
    level: str
    status: str
    message: str


@dataclass(frozen=True)
class PermissionGuard:
    component_type: str
    component: str
    operation: str
    permission: str
    source: str
    scope: str
    protection: Protection
    conditions: tuple[str, ...] = ()


@dataclass(frozen=True)
class PermissionReport:
    guards: tuple[PermissionGuard, ...]
    notes: tuple[str, ...]


def _unknown(raw, message):
    return Protection(str(raw) if raw is not None else 'unresolved', 'UNRESOLVED', message)


def protection_level(raw):
    """Decode only declared protection values. Missing declarations use another path."""
    if raw is None:
        value, omitted = 0, True
    else:
        omitted = False
        text = str(raw).strip()
        if re.fullmatch(r'0[xX][0-9a-fA-F]+|[0-9]+', text):
            value = int(text, 16 if text.lower().startswith('0x') else 10)
        else:
            parts = [part.strip().casefold() for part in text.split('|')]
            bases = {name.casefold(): number for number, name in BASE_LEVELS.items()}
            selected = [part for part in parts if part in bases]
            if len(selected) != 1 or any(part not in bases and part not in FLAG_NAMES for part in parts):
                return _unknown(raw, 'Protection value could not be resolved from this manifest.')
            value = bases[selected[0]]
            for part in parts:
                if part in FLAG_NAMES:
                    value |= FLAG_NAMES[part]
    base = value & 0xF
    if base not in BASE_LEVELS or value & ~(sum(FLAGS) | 0xF):
        return _unknown(raw, 'Protection value contains an unknown base or flags.')
    # PermissionInfo normalizes the deprecated base value to signature|privileged.
    if base == 3:
        base, value = 2, (value & ~0xF) | 2 | 0x10
    flags = [name for bit, name in FLAGS.items() if value & bit]
    label = '|'.join([BASE_LEVELS[base], *flags])
    if omitted:
        label += ' (default, protectionLevel omitted)'
    if base == 0:
        if flags:
            return Protection(label, 'REVIEW', 'Normal base with additional flags. Verify the applicable grant rules.')
        return Protection(label, 'WARNING', 'Potentially weak guard. Unrelated apps can request and automatically receive this permission.')
    if base == 1:
        return Protection(label, 'REVIEW', 'User-granted access is possible. This permission does not restrict access to trusted signers.')
    if value & 0x80:
        return Protection(label, 'REVIEW', 'The pre23 compatibility flag can grant access to apps targeting an SDK below 23. Review this additional grant path.')
    return Protection(label, 'RESTRICTED', 'Signature-based or explicit platform grant rules apply. Additional flags are shown for review.')


def _attr(element, name):
    return element.get(ANDROID + name)


def _number(value):
    if value is not None and re.fullmatch(r'0[xX][0-9a-fA-F]+|[0-9]+', value):
        return int(value, 16 if value.lower().startswith('0x') else 10)
    return None


def _boolean(value, default=True):
    if value is None:
        return default
    if value.lower() in {'true', '1', '-1', '0xffffffff'}:
        return True
    if value.lower() in {'false', '0', '0x0'}:
        return False
    return None


def _named(package, name):
    if not name:
        return '(unnamed)'
    if name.startswith('.'):
        return package + name
    return package + '.' + name if '.' not in name and package else name


def _requirement(element, attribute, fallback, source):
    value = _attr(element, attribute)
    return fallback if value is None else (value, source + ' android:' + attribute)


def analyze_custom_permissions(xml):
    """Evaluate custom guards from a stored manifest without querying a device.

    Explicitly private/disabled components are omitted. Unresolved enabled or
    exported values produce conditional rows instead of claiming reachability.
    Provider path permissions are alternate grants for matching paths, not a
    replacement for a successful provider-wide permission check.
    """
    if not isinstance(xml, (str, bytes)) or not xml:
        raise ValueError('Stored manifest is unavailable.')
    if len(xml) > 16 * 1024 * 1024:
        raise ValueError('Stored manifest exceeds 16 MiB.')
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f'Stored manifest is invalid: {exc}') from exc
    if root.tag != 'manifest' or len(root.findall('application')) != 1:
        raise ValueError('Expected one manifest application element.')
    application = root.find('application')
    package = root.get('package', '')
    declarations = {}
    for node in root.findall('permission'):
        name = _attr(node, 'name')
        if name:
            declarations.setdefault(name, []).append(node)

    def declared(name):
        if name.startswith(('@', '?')):
            return _unknown(name, 'Permission name is an unresolved resource reference.')
        matches = declarations.get(name, [])
        if not matches:
            return _unknown(None, 'Potentially orphaned permission. No declaration in this APK; external ownership is unverified.')
        if len(matches) != 1:
            return _unknown(None, 'Duplicate permission declarations prevent a reliable classification.')
        node = matches[0]
        result = protection_level(_attr(node, 'protectionLevel'))
        if 'knownSigner' in result.level and not _attr(node, 'knownCerts'):
            return Protection(result.level, 'REVIEW', 'knownSigner is present without knownCerts. Verify the intended trusted signer configuration.')
        return result

    sdk = root.find('uses-sdk')
    minimum = _number(_attr(sdk, 'minSdkVersion')) if sdk is not None and _attr(sdk, 'minSdkVersion') is not None else 1
    target = _number(_attr(sdk, 'targetSdkVersion')) if sdk is not None and _attr(sdk, 'targetSdkVersion') is not None else minimum
    app_enabled = _boolean(_attr(application, 'enabled'))
    if app_enabled is False:
        return PermissionReport((), ('Application is disabled in the stored manifest.',))
    inherited = (_attr(application, 'permission'), 'application android:permission')
    guards, notes = [], []

    for node in application:
        if node.tag not in {'activity', 'activity-alias', 'service', 'receiver', 'provider'}:
            continue
        name = _named(package, _attr(node, 'name'))
        enabled = _boolean(_attr(node, 'enabled'))
        if enabled is False:
            continue
        conditions = []
        if app_enabled is None or enabled is None:
            conditions.append('Enabled state is unresolved.')
        exported_raw = _attr(node, 'exported')
        if exported_raw is not None:
            exported = _boolean(exported_raw)
        elif node.tag == 'provider':
            exported = target < 17 if target is not None else None
            if exported:
                conditions.append('Provider exported default applies because targetSdkVersion is below 17.')
        elif node.find('intent-filter') is None:
            exported = False
        elif target is None or target >= 31:
            exported = None
            conditions.append('Missing explicit exported value with an intent filter. Android 12+ installation rules depend on targetSdkVersion.')
        else:
            exported = True
            conditions.append('Exported by the intent-filter default for targetSdkVersion below 31.')
        if exported is False:
            continue
        if exported is None:
            conditions.append('Exported state is unresolved; external reachability is unverified.')

        def append(operation, requirement, scope='component'):
            permission, source = requirement
            if not permission or permission.startswith(EXCLUDED_PREFIXES):
                return
            guards.append(PermissionGuard(node.tag, name, operation, permission, source,
                                          scope, declared(permission), tuple(conditions)))

        if node.tag == 'activity-alias':
            # Android's alias parser requires an explicit permission on the
            # alias; neither target nor application permission is inherited.
            append('launch', _requirement(node, 'permission', (None, ''), 'activity-alias'))
        elif node.tag == 'provider':
            common = _requirement(node, 'permission', inherited, 'provider')
            for operation in ('read', 'write'):
                append(operation, _requirement(node, operation + 'Permission', common, 'provider'), 'provider-wide')
            for path_node in node.findall('path-permission'):
                # ParsedProviderUtils chooses the first present selector in
                # this order, rather than combining attributes on one node.
                selectors = [(key, _attr(path_node, key)) for key in ('pathAdvancedPattern', 'pathPattern', 'pathPrefix', 'pathSuffix', 'path')
                             if _attr(path_node, key) is not None]
                if not selectors:
                    if any(_attr(path_node, field) and not _attr(path_node, field).startswith(EXCLUDED_PREFIXES)
                           for field in ('permission', 'readPermission', 'writePermission')):
                        notes.append(f'{name}: path-permission has no path selector. Its scope is unresolved.')
                    continue
                common = (_attr(path_node, 'permission'), 'path-permission android:permission')
                for key, value in selectors[:1]:
                    scope = f'matching path ({key}={value!r}), alternate permission grant'
                    for operation in ('read', 'write'):
                        append(operation, _requirement(path_node, operation + 'Permission', common, 'path-permission'), scope)
        else:
            operation = {'activity': 'launch', 'service': 'start/bind', 'receiver': 'send broadcast'}[node.tag]
            append(operation, _requirement(node, 'permission', inherited, node.tag))

    return PermissionReport(tuple(guards), tuple(notes))
