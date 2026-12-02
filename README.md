# UiPath incident endpoint test

A one-file program that checks this machine can reach the UiPath ServiceNow automation and invokes it once.
Needs only Java 17+ (no Maven, no libraries).

## Set up

1. Copy `uipath-test.properties.example` to `uipath-test.properties` and fill in `url` and `api_key`
   (or set the `UIPATH_API_KEY` environment variable instead of putting the key in the file).
   If the UiPath team said the key goes in a header like `X-API-Key`, change `auth_header` / `auth_scheme`.
2. Edit `payload.json` so the field names match what the UiPath team's automation expects.
   It's prefilled with the incident fields we used before, marked as a TEST.

## Run (Command Prompt, in this folder)

```
java UiPathTest.java --check-only     network checks only: DNS, connection, HTTPS certificate. Sends nothing.
java UiPathTest.java                  checks, shows the payload, asks YES, then invokes once
```

It prints the HTTP status, response headers and body, and a plain-English explanation of the result
(wrong key, wrong path, payload rejected, blocked network, certificate problem...). If UiPath answers
"202 Accepted" with a status link, it keeps checking that link until the run finishes.

**A successful invoke will most likely create a real incident.** Close it afterwards, or ask the UiPath
team whether they have a test mode.

If step 3 (HTTPS certificate) fails on the company laptop, run:
`java -Djavax.net.ssl.trustStoreType=Windows-ROOT UiPathTest.java`

Don't commit or share `uipath-test.properties`; it contains the API key (it's in `.gitignore`).
When asking the UiPath team for help, send them the output: the key is shown masked.
