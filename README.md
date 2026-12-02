# UiPath incident endpoint test (OAuth 2.0)

A one-file program that checks this machine can reach the UiPath ServiceNow automation, gets an OAuth 2.0
access token with the external application's App ID and App Secret, and invokes the API once.
Needs only Java 17+ (no Maven, no libraries).

## Set up

1. Copy `uipath-test.properties.example` to `uipath-test.properties` and fill in (just the value after the `=`):
   - `api_url`: the API endpoint the UiPath team gave you
   - `app_id` and `app_secret`: the external application's credentials
     (or set the `UIPATH_APP_SECRET` environment variable instead of putting the secret in the file)
   - `scope`: the scopes the UiPath team gave the application, separated by spaces
   - `token_url`: leave empty unless the UiPath team gave you one; it's worked out from `api_url`
     (Automation Cloud: `https://cloud.uipath.com/identity_/connect/token`)
2. Edit `payload.json` so the field names match what the UiPath automation expects.
   It's prefilled with the incident fields we used before, marked as a TEST.

## Run (Command Prompt, in this folder)

```
java UiPathTest.java --check-only     network checks for the token server and the API. Sends nothing.
java UiPathTest.java                  checks, gets a token, shows the payload, asks YES, invokes once
```

It shows each step: network checks, the token request (with the scopes actually granted), then the API
call's status, headers and body, with a plain-English explanation of any failure (wrong ID/secret, scope
not allowed, token not accepted by the API, wrong path, payload rejected, blocked network, certificate
problem). If UiPath answers "202 Accepted" with a status link, it keeps checking until the run finishes.

**A successful invoke will most likely create a real incident.** Close it afterwards, or ask the UiPath
team whether they have a test mode.

If the HTTPS certificate check fails on the company laptop, run:
`java -Djavax.net.ssl.trustStoreType=Windows-ROOT UiPathTest.java`

Don't commit or share `uipath-test.properties`; it contains the app secret (it's in `.gitignore`).
The program's output masks the secret and the token, so it's safe to send to the UiPath team.
