# Custom permissions in Mango exposure reports

Run `show exposure` after loading an application. The custom-permissions section connects each included component's permission requirement to its declaration in the stored manifest. The same command continues to support redirection and pipes.

Names starting with `android.permission.` or `com.google.` are excluded from this section, including when such a name is declared in the APK. The check focuses on the remaining custom permission requirements.

## What the report shows

Each row identifies the component, operation, custom permission, protection level, attribute that supplies the requirement and its scope. The statuses describe manifest evidence.

| Status | Meaning |
| --- | --- |
| `WARNING` | A declared custom permission uses plain `normal` protection, including the default when `protectionLevel` is omitted. Requesting unrelated apps can receive that permission automatically. |
| `REVIEW` | A permission uses `dangerous` protection, has a compatibility grant such as `pre23`, uses an unusual base/flag combination, or has incomplete `knownSigner` configuration. |
| `RESTRICTED` | The resolved declaration uses signature, privileged or internal grant rules. Additional flags are displayed. This describes the permission grant rules and does not certify the component's implementation. |
| `UNRESOLVED` | The permission is absent from this APK's declarations, has duplicate declarations, or has an unresolved name/protection value. A locally absent declaration may be externally defined or orphaned. Device-wide ownership remains unverified. |

`dangerous` protection is reported as potentially user-granted access. It is not described as an automatic grant. Deprecated `signatureOrSystem` values are normalized to `signature|privileged`. Symbolic, decimal and hexadecimal values are supported, and recognized flags are retained. Unknown bits or conflicting base names remain unresolved. The default `normal` level applies only to a declared permission with an omitted level.

Permission declarations are read independently of `<uses-permission>`, so an app does not have to request its own guard permission for the report to identify it.

## Component rules

- Activities, services and receivers inherit the application permission when their own attribute is absent. An explicit empty permission clears that requirement.
- Activity aliases use their explicit permission. The target activity and application permissions are not inherited by the alias.
- Provider `readPermission` and `writePermission` override its generic permission for their respective operations. The generic permission falls back to the application permission. An explicit empty operation permission clears that operation's requirement.
- A provider path permission is reported for its selected path and operation. It can supply an alternate permission grant for matching URIs. It does not remove a successful provider-wide grant. When one path entry has multiple selectors, the current Android parser precedence is applied: advanced pattern, simple pattern, prefix, suffix, literal path.
- Explicitly disabled applications/components and explicitly unexported components are omitted. For omitted provider `exported`, the target-SDK default is used. Intent-filter export defaults are used for targets below 31. Resource-valued booleans, unknown target SDKs and missing required export declarations are shown as conditional instead of asserting reachability.

This is a review of the stored manifest under modern Android parsing rules. Live component enablement, older-platform behavior, dynamically registered components, URI grants, certificate contents and code-level caller checks are outside the report. An exposed component with a weak permission may still apply additional authorization in code. These warnings identify review candidates, not proven exploitable vulnerabilities.

## Data compatibility

No database migration or APK re-import is needed when the existing application record contains its full manifest. The analysis does not query a device, decompile code, invoke external tools, or modify stored analysis and notes. Missing or malformed manifest data produces an explicit unavailable message. The regular `show permissions` command retains its previous database-backed listing.

The focused tests cover permission declarations without requests, inherited/overridden guards, exclusions, provider paths, aliases, protection flags, unresolved metadata, output redirection and database preservation. An optional SDK fixture verifies the same classifications after actual binary-manifest parsing. It never installs an application.

## Reference behavior

- [Android permission declarations](https://developer.android.com/guide/topics/manifest/permission-element)
- [Android custom-permission risks](https://developer.android.com/privacy-and-security/risks/custom-permissions)
- [Activity aliases](https://developer.android.com/guide/topics/manifest/activity-alias-element)
- [Provider permissions](https://developer.android.com/guide/topics/manifest/provider-element) and [path permissions](https://developer.android.com/guide/topics/manifest/path-permission-element)
- [Android provider parsing](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/com/android/internal/pm/pkg/component/ParsedProviderUtils.java) and [provider access checks](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/content/ContentProvider.java)
