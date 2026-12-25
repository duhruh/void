# `:feature-autofill`

Android `AutofillService` module providing browser and native app credential matching, Android 11+ inline keyboard suggestion chips, and save prompts.

See [`../README.md`](../README.md) for workspace setup.

## Key Files

- `AssistStructureParser.kt`: walks the Android `AssistStructure` to extract browser `webDomain`, app package name (`androidapp://`), and username/password/OTP `AutofillId` targets.
- `CredentialMatcher.kt`: ranks vault entries against parsed request domains, subdomains, and Android package identifiers.
- `VoidAutofillService.kt`: handles `onFillRequest` and `onSaveRequest`, builds Android 11+ inline presentation chips, and resolves live vault entries through `AutofillBridgeRegistry` (registered by `:app`'s `VoidApplication`).
- `src/main/res/xml/autofill_service_config.xml`: declares autofill service metadata and compatibility settings.

## Tests

```bash
# Run unit tests for :feature-autofill (CredentialMatcherTest)
./gradlew :feature-autofill:testDebugUnitTest
```
