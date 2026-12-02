import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Scanner;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Connectivity + invoke test for the UiPath ServiceNow incident automation, using OAuth 2.0
 * (UiPath external application, client credentials: app id + app secret -> access token -> API call).
 * No libraries needed. Run from this folder:
 *
 *   java UiPathTest.java                 checks the network path, then asks before invoking
 *   java UiPathTest.java --check-only    network checks only, sends nothing
 *   java UiPathTest.java --yes           invokes without asking (for repeat runs)
 *
 * Settings come from uipath-test.properties (copy uipath-test.properties.example).
 * The app secret can instead come from the UIPATH_APP_SECRET environment variable.
 * What gets sent is payload.json, exactly as written (with {{now}} replaced by the current time).
 */
public class UiPathTest {

    public static void main(String[] args) throws Exception {
        List<String> flags = List.of(args);
        Properties p = load(Path.of("uipath-test.properties"));

        if (p.getProperty("api_url") == null && p.getProperty("url") != null) p.setProperty("api_url", p.getProperty("url"));
        String url = req(p, "api_url");
        String method = p.getProperty("method", "POST").trim().toUpperCase();
        String appId = req(p, "app_id");
        String appSecret = firstNonBlank(System.getenv("UIPATH_APP_SECRET"), p.getProperty("app_secret"));
        if (appSecret == null || isPlaceholder(appSecret)) {
            die("app_secret in " + propsFile + " is missing or still the example value (or set the UIPATH_APP_SECRET environment variable).");
        }
        String scope = p.getProperty("scope", "").trim();
        Path payloadFile = Path.of(p.getProperty("payload_file", "payload.json").trim());
        int timeout = Integer.parseInt(p.getProperty("timeout_seconds", "60").trim());
        String proxy = p.getProperty("proxy", "").trim();
        int pollMinutes = Integer.parseInt(p.getProperty("poll_minutes", "5").trim());

        if (!url.matches("(?i)https?://\\S+")) {
            die("url must start with https:// (or http://) and contain no spaces. It currently reads: " + url);
        }
        URI uri = URI.create(url);
        String tokenUrl = firstNonBlank(p.getProperty("token_url"), defaultTokenUrl(uri));
        if (!tokenUrl.matches("(?i)https?://\\S+")) die("token_url must start with https://. It currently reads: " + tokenUrl);
        URI tokenUri = URI.create(tokenUrl);

        System.out.println("API:      " + method + " " + mask(url));
        System.out.println("Token:    POST " + tokenUrl + (p.getProperty("token_url") == null ? "  (worked out from api_url; set token_url to override)" : ""));
        System.out.println("App id:   " + appId + "   secret: " + maskKey(appSecret));
        System.out.println("Scope:    " + (scope.isEmpty() ? "(none requested)" : scope));
        System.out.println("Proxy:    " + (proxy.isEmpty() ? "none (direct)" : proxy));
        System.out.println();

        // Network checks for the identity server, then the API server if it's a different host.
        if (!networkChecks(tokenUri, proxy, "identity (token) server")) return;
        if (!(tokenUri.getHost().equalsIgnoreCase(uri.getHost()) && port(tokenUri) == port(uri))) {
            if (!networkChecks(uri, proxy, "API server")) return;
        }

        if (flags.contains("--check-only")) {
            System.out.println("\nNetwork path looks fine. Nothing was sent (--check-only).");
            return;
        }

        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL);
        if (!proxy.isEmpty()) {
            String[] hp = proxy.split(":");
            b.proxy(ProxySelector.of(new InetSocketAddress(hp[0], hp.length > 1 ? Integer.parseInt(hp[1]) : 8080)));
        }
        HttpClient http = b.build();

        // ---------------------------------------------------------------- token
        step("Getting an OAuth access token");
        String form = "grant_type=client_credentials&client_id=" + enc(appId) + "&client_secret=" + enc(appSecret)
                + (scope.isEmpty() ? "" : "&scope=" + enc(scope));
        HttpResponse<String> tok;
        try {
            tok = http.send(HttpRequest.newBuilder(tokenUri).timeout(Duration.ofSeconds(timeout))
                    .header("Content-Type", "application/x-www-form-urlencoded").header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            fail(e.getClass().getSimpleName() + ": " + e.getMessage(), "Could not reach the token endpoint; see the checks above.");
            return;
        }
        String accessToken = jsonString(tok.body(), "access_token");
        if (tok.statusCode() != 200 || accessToken == null) {
            System.out.println("FAILED\n   HTTP " + tok.statusCode() + ": " + oneLine(tok.body(), 400));
            explainTokenError(tok.statusCode(), jsonString(tok.body(), "error"), scope);
            return;
        }
        ok();
        String granted = jsonString(tok.body(), "scope");
        System.out.println("   token " + maskKey(accessToken) + ", valid for " + jsonNumber(tok.body(), "expires_in") + " s"
                + (granted == null ? "" : ", scopes granted: " + granted));
        String authValue = "Bearer " + accessToken;

        // ---------------------------------------------------------------- 4. invoke
        if (!Files.exists(payloadFile)) die("Payload file not found: " + payloadFile.toAbsolutePath());
        String body = Files.readString(payloadFile, StandardCharsets.UTF_8)
                .replace("{{now}}", LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
        System.out.println("\nPayload (" + payloadFile + "):\n" + body.strip() + "\n");
        if (!flags.contains("--yes")) {
            System.out.print("This will probably create a REAL ServiceNow incident. Type YES to invoke: ");
            String answer = new Scanner(System.in).nextLine();
            System.out.println();
            if (!"YES".equals(answer.trim())) { System.out.println("Cancelled - nothing sent."); return; }
        }

        HttpRequest.Builder rq = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(timeout))
                .header("Content-Type", "application/json").header("Accept", "application/json")
                .header("Authorization", authValue);
        extraHeaders(p).forEach(rq::header);
        rq.method(method, "GET".equals(method) ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));

        step("Calling the API: " + method);
        long t0 = System.nanoTime();
        HttpResponse<String> res;
        try {
            res = http.send(rq.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            fail(e.getClass().getSimpleName() + ": " + e.getMessage(), "The request did not get an answer; see steps above.");
            return;
        }
        System.out.printf("   HTTP %d in %d ms%n", res.statusCode(), (System.nanoTime() - t0) / 1_000_000);
        printResponse(res);
        explain(res.statusCode());

        // UiPath API triggers answer 202 Accepted with a Location to poll when the run is asynchronous.
        String location = res.headers().firstValue("Location").orElse(null);
        if (res.statusCode() == 202 && location != null && pollMinutes > 0) {
            URI pollUri = uri.resolve(location);
            System.out.println("\nThe automation was accepted and runs in the background. Polling " + mask(pollUri.toString())
                    + " every 10 s for up to " + pollMinutes + " min...");
            long deadline = System.currentTimeMillis() + pollMinutes * 60_000L;
            while (System.currentTimeMillis() < deadline) {
                Thread.sleep(10_000);
                HttpRequest.Builder pr = HttpRequest.newBuilder(pollUri).timeout(Duration.ofSeconds(timeout)).GET()
                        .header("Accept", "application/json")
                        .header("Authorization", authValue);
                extraHeaders(p).forEach(pr::header);
                HttpResponse<String> pres = http.send(pr.build(), HttpResponse.BodyHandlers.ofString());
                System.out.println("   HTTP " + pres.statusCode() + " " + oneLine(pres.body(), 160));
                if (pres.statusCode() != 202) {
                    printResponse(pres);
                    break;
                }
            }
        }
    }

    // ---------------------------------------------------------------- network checks

    static boolean networkChecks(URI u, String proxy, String what) {
        String host = u.getHost();
        int port = port(u);
        System.out.println("Checking the " + what + " (" + host + ":" + port + ")");
        step("  DNS lookup");
        try {
            StringBuilder ips = new StringBuilder();
            for (InetAddress a : InetAddress.getAllByName(host)) ips.append(a.getHostAddress()).append(' ');
            System.out.println("OK  " + ips.toString().trim());
        } catch (IOException e) {
            fail("cannot resolve " + host + ": " + e.getMessage(),
                    "The name is wrong, or this machine can't see that DNS name (internal-only name? VPN off?).");
            if (proxy.isEmpty()) return false;
            System.out.println("   (continuing: a proxy is configured and may resolve it)");
        }
        if (!proxy.isEmpty()) {
            System.out.println("  Connection checks skipped (going through the proxy)");
            return true;
        }
        step("  TCP connection");
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 10_000);
            ok();
        } catch (IOException e) {
            fail("cannot connect: " + e.getMessage(),
                    "A firewall is blocking this machine, or the service only accepts certain networks / IPs. "
                            + "If the company uses a proxy for outside sites, set proxy= in the properties file.");
            return false;
        }
        if ("https".equalsIgnoreCase(u.getScheme())) {
            step("  HTTPS certificate");
            try (SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket()) {
                s.connect(new InetSocketAddress(host, port), 10_000);
                s.setSoTimeout(10_000);
                s.startHandshake();
                System.out.println("OK  " + s.getSession().getProtocol());
            } catch (IOException e) {
                fail("TLS handshake failed: " + e.getMessage(),
                        "Usually the company inspects HTTPS with its own certificate, which Java doesn't trust. "
                                + "On Windows, run with:  java -Djavax.net.ssl.trustStoreType=Windows-ROOT UiPathTest.java");
                return false;
            }
        }
        return true;
    }

    static int port(URI u) {
        return u.getPort() != -1 ? u.getPort() : "https".equalsIgnoreCase(u.getScheme()) ? 443 : 80;
    }

    /**
     * UiPath Automation Cloud: https://cloud.uipath.com/identity_/connect/token (the identity_ service sits at the
     * root of the same host as orchestrator_). Standalone / Automation Suite: https://{host}/identity/connect/token.
     */
    static String defaultTokenUrl(URI api) {
        String base = api.getScheme() + "://" + api.getHost() + (api.getPort() == -1 ? "" : ":" + api.getPort());
        boolean cloud = api.getPath() != null && api.getPath().contains("orchestrator_")
                || api.getHost().toLowerCase().endsWith("uipath.com") || api.getHost().toLowerCase().endsWith("uipath.us");
        return base + (cloud ? "/identity_/connect/token" : "/identity/connect/token");
    }

    static void explainTokenError(int code, String error, String scope) {
        String e = error == null ? "" : error;
        String msg = switch (e) {
            case "invalid_client" -> "invalid_client: app_id or app_secret is wrong (or the secret expired / was regenerated). "
                    + "Copy both again from the UiPath team, with no spaces.";
            case "invalid_scope" -> "invalid_scope: the app isn't allowed one of the scopes requested (" + scope + "). "
                    + "Use exactly the scopes the UiPath team gave the external application, separated by spaces.";
            case "unauthorized_client" -> "unauthorized_client: the app isn't set up for the client-credentials flow. "
                    + "Ask the UiPath team to make it a confidential application with application scopes.";
            case "invalid_request" -> "invalid_request: something is missing from the token request; check app_id, app_secret and scope.";
            default -> code == 404 ? "404 on the token URL: set token_url to the address the UiPath team gave you "
                    + "(Automation Cloud: https://cloud.uipath.com/identity_/connect/token)."
                    : code == 400 && scope.isEmpty() ? "400 with no scope requested: UiPath usually needs scope= set to the app's scopes."
                    : "The identity server refused the request; send the response above to the UiPath team.";
        };
        System.out.println("\n=> " + msg);
    }

    /** Minimal JSON reader for the few flat fields we need (no libraries). */
    static String jsonString(String body, String field) {
        if (body == null) return null;
        var m = java.util.regex.Pattern.compile("\"" + field + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(body);
        return m.find() ? m.group(1).replace("\\/", "/") : null;
    }

    static String jsonNumber(String body, String field) {
        if (body == null) return "?";
        var m = java.util.regex.Pattern.compile("\"" + field + "\"\\s*:\\s*([0-9]+)").matcher(body);
        return m.find() ? m.group(1) : "?";
    }

    static String enc(String s) {
        return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- output helpers

    static void printResponse(HttpResponse<String> res) {
        System.out.println("   Response headers:");
        res.headers().map().forEach((k, v) -> {
            if (!k.equalsIgnoreCase("set-cookie")) System.out.println("     " + k + ": " + String.join(", ", v));
        });
        String body = res.body() == null ? "" : res.body();
        System.out.println("   Response body:\n" + (body.isBlank() ? "     (empty)" : indent(body.length() > 4000 ? body.substring(0, 4000) + "\n...(cut)" : body)));
    }

    static void explain(int code) {
        String msg = switch (code / 100) {
            case 2 -> "SUCCESS: OAuth worked and the endpoint accepted the request. Check ServiceNow for the new incident (and close it if it was a test).";
            case 3 -> "Redirected; check the url is the API address, not a sign-in page.";
            default -> switch (code) {
                case 400 -> "400 Bad Request: reached the service, but the payload isn't what it expects. Compare payload.json's field names/format with what the UiPath team gave you.";
                case 401 -> "401 Unauthorized: the token was issued but this API didn't accept it. Usually the app lacks the scope this API needs (compare 'scopes granted' above with what the UiPath team set), or token and API are on different tenants.";
                case 403 -> "403 Forbidden: the token is valid but the app isn't allowed to run this (folder/role access in Orchestrator), or your IP isn't allowed. Ask the UiPath team.";
                case 404 -> "404 Not Found: the host is right but the path isn't. Check the full url (tenant / folder / trigger name).";
                case 405 -> "405 Method Not Allowed: try method=GET or POST as the UiPath team specified.";
                case 407 -> "407: the company proxy wants authentication.";
                case 409 -> "409 Conflict: the robot may be busy or the job already running. Try again shortly.";
                case 415 -> "415: the service wants a different Content-Type; ask the UiPath team.";
                case 429 -> "429: rate limited; wait and retry.";
                default -> code >= 500 ? code + ": the request reached UiPath but failed on their side; send them the response above." : "Unexpected status.";
            };
        };
        System.out.println("\n=> " + msg);
    }

    static void step(String s) { System.out.print(s + " ... "); }
    static void ok() { System.out.println("OK"); }
    static void fail(String what, String hint) {
        System.out.println("FAILED\n   " + what + "\n   Hint: " + hint);
    }

    // ---------------------------------------------------------------- config helpers

    static Path propsFile;

    static Properties load(Path f) throws IOException {
        propsFile = f.toAbsolutePath();
        if (!Files.exists(f)) {
            String hint = Files.exists(Path.of("uipath-test.properties.txt"))
                    ? " Found uipath-test.properties.txt instead: Windows added .txt - rename it without the .txt."
                    : " Copy uipath-test.properties.example to uipath-test.properties and fill it in.";
            die("Missing " + propsFile + "." + hint);
        }
        String text = Files.readString(f, StandardCharsets.UTF_8);
        if (text.startsWith("\uFEFF")) text = text.substring(1);          // Notepad's UTF-8 "BOM"
        Properties raw = new Properties();
        raw.load(new java.io.StringReader(text));
        Properties p = new Properties();                                    // keys are case-insensitive
        for (String k : raw.stringPropertyNames()) {
            String key = k.trim();
            if (!key.startsWith("header.")) key = key.toLowerCase();
            p.setProperty(key, clean(raw.getProperty(k)));
        }
        System.out.println("Settings: " + propsFile);
        System.out.println("Keys found: " + new java.util.TreeSet<>(p.stringPropertyNames()));
        return p;
    }

    /** Trims, and removes quotes or <angle brackets> wrapped around a real value. */
    static String clean(String v) {
        if (v == null) return null;
        String t = v.trim();
        if (t.length() >= 2 && ((t.startsWith("\"") && t.endsWith("\"")) || (t.startsWith("'") && t.endsWith("'")))) {
            t = t.substring(1, t.length() - 1).trim();
        }
        if (t.startsWith("<") && t.endsWith(">") && !isPlaceholder(t)) t = t.substring(1, t.length() - 1).trim();
        return t;
    }

    /** The untouched example values, e.g. <https://...> or <paste the key here>. */
    static boolean isPlaceholder(String v) {
        String t = v.trim().toLowerCase();
        return t.isEmpty() || t.equals("<https://...>") || t.contains("paste the") || t.equals("https://...");
    }

    /** header.X-Name=value lines in the properties file become extra request headers (e.g. a tenant or folder id). */
    static Map<String, String> extraHeaders(Properties p) {
        Map<String, String> m = new java.util.LinkedHashMap<>();
        for (String k : p.stringPropertyNames()) {
            if (k.startsWith("header.") && !p.getProperty(k).isBlank()) m.put(k.substring(7), p.getProperty(k).trim());
        }
        return m;
    }

    static String req(Properties p, String k) {
        String v = p.getProperty(k);
        if (v == null) {
            die("No '" + k + "=' line was found in " + propsFile + ".\nMake sure the line starts with " + k
                    + "= (no # in front) and that you saved the file you're running from.");
        }
        if (isPlaceholder(v)) die(k + " in " + propsFile + " still has the example value (" + v + "). Replace it with the real value.");
        return v.trim();
    }

    static String firstNonBlank(String... v) {
        for (String s : v) if (s != null && !s.isBlank()) return s.trim();
        return null;
    }

    static String maskKey(String k) {
        return k.length() <= 8 ? "****" : k.substring(0, 4) + "..." + k.substring(k.length() - 4) + " (" + k.length() + " chars)";
    }

    /** Hides query-string values (some endpoints carry keys there). */
    static String mask(String url) {
        return url.replaceAll("([?&][^=&]+=)[^&]+", "$1***");
    }

    static String indent(String s) { return "     " + s.replace("\n", "\n     "); }
    static String oneLine(String s, int max) {
        String t = s == null ? "" : s.replaceAll("\\s+", " ");
        return t.length() <= max ? t : t.substring(0, max - 3) + "...";
    }

    static void die(String m) { System.err.println(m); System.exit(1); }
}
