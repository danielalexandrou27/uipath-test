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
 * Connectivity + invoke test for the UiPath ServiceNow incident automation.
 * No libraries needed. Run from this folder:
 *
 *   java UiPathTest.java                 checks the network path, then asks before invoking
 *   java UiPathTest.java --check-only    network checks only, sends nothing
 *   java UiPathTest.java --yes           invokes without asking (for repeat runs)
 *
 * Settings come from uipath-test.properties (copy uipath-test.properties.example).
 * The API key can instead come from the UIPATH_API_KEY environment variable.
 * What gets sent is payload.json, exactly as written (with {{now}} replaced by the current time).
 */
public class UiPathTest {

    public static void main(String[] args) throws Exception {
        List<String> flags = List.of(args);
        Properties p = load(Path.of("uipath-test.properties"));

        String url = req(p, "url");
        String method = p.getProperty("method", "POST").trim().toUpperCase();
        String apiKey = firstNonBlank(System.getenv("UIPATH_API_KEY"), p.getProperty("api_key"));
        if (apiKey == null || apiKey.contains("<")) die("Set api_key in uipath-test.properties (or the UIPATH_API_KEY environment variable).");
        String authHeader = p.getProperty("auth_header", "Authorization").trim();
        String authScheme = p.getProperty("auth_scheme", "Bearer").trim();
        Path payloadFile = Path.of(p.getProperty("payload_file", "payload.json").trim());
        int timeout = Integer.parseInt(p.getProperty("timeout_seconds", "60").trim());
        String proxy = p.getProperty("proxy", "").trim();
        int pollMinutes = Integer.parseInt(p.getProperty("poll_minutes", "5").trim());

        URI uri = URI.create(url);
        String host = uri.getHost();
        int port = uri.getPort() != -1 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;

        System.out.println("Endpoint: " + method + " " + mask(url));
        System.out.println("Auth:     " + authHeader + ": " + (authScheme.isEmpty() ? "" : authScheme + " ") + maskKey(apiKey));
        System.out.println("Proxy:    " + (proxy.isEmpty() ? "none (direct)" : proxy));
        System.out.println();

        // ---------------------------------------------------------------- 1. DNS
        step("1. DNS lookup of " + host);
        try {
            for (InetAddress a : InetAddress.getAllByName(host)) System.out.println("   " + a.getHostAddress());
            ok();
        } catch (IOException e) {
            fail("cannot resolve " + host + ": " + e.getMessage(),
                    "The name is wrong, or this machine can't see that DNS name (internal-only name? VPN off?).");
            if (proxy.isEmpty()) return;
            System.out.println("   (continuing: a proxy is configured and may resolve it)");
        }

        // ---------------------------------------------------------------- 2. TCP + TLS (direct only)
        if (proxy.isEmpty()) {
            step("2. TCP connection to " + host + ":" + port);
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(host, port), 10_000);
                ok();
            } catch (IOException e) {
                fail("cannot connect: " + e.getMessage(),
                        "A firewall is blocking this machine, or the service only accepts certain networks / IPs. "
                                + "If the company uses a proxy for outside sites, set proxy= in the properties file.");
                return;
            }
            if ("https".equalsIgnoreCase(uri.getScheme())) {
                step("3. TLS (HTTPS certificate) handshake");
                try (SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket()) {
                    s.connect(new InetSocketAddress(host, port), 10_000);
                    s.setSoTimeout(10_000);
                    s.startHandshake();
                    System.out.println("   " + s.getSession().getProtocol() + ", certificate: "
                            + s.getSession().getPeerPrincipal().getName());
                    ok();
                } catch (IOException e) {
                    fail("TLS handshake failed: " + e.getMessage(),
                            "Usually the company inspects HTTPS with its own certificate, which Java doesn't trust. "
                                    + "On Windows, run with:  java -Djavax.net.ssl.trustStoreType=Windows-ROOT UiPathTest.java");
                    return;
                }
            }
        } else {
            step("2. TCP/TLS checks skipped (going through the proxy)");
            System.out.println();
        }

        if (flags.contains("--check-only")) {
            System.out.println("\nNetwork path looks fine. Nothing was sent (--check-only).");
            return;
        }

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

        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL);
        if (!proxy.isEmpty()) {
            String[] hp = proxy.split(":");
            b.proxy(ProxySelector.of(new InetSocketAddress(hp[0], hp.length > 1 ? Integer.parseInt(hp[1]) : 8080)));
        }
        HttpClient http = b.build();

        HttpRequest.Builder rq = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(timeout))
                .header("Content-Type", "application/json").header("Accept", "application/json")
                .header(authHeader, authScheme.isEmpty() ? apiKey : authScheme + " " + apiKey);
        extraHeaders(p).forEach(rq::header);
        rq.method(method, "GET".equals(method) ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));

        step("4. " + method + " request");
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
            System.out.println("\n5. The automation was accepted and runs in the background. Polling " + mask(pollUri.toString())
                    + " every 10 s for up to " + pollMinutes + " min...");
            long deadline = System.currentTimeMillis() + pollMinutes * 60_000L;
            while (System.currentTimeMillis() < deadline) {
                Thread.sleep(10_000);
                HttpRequest.Builder pr = HttpRequest.newBuilder(pollUri).timeout(Duration.ofSeconds(timeout)).GET()
                        .header("Accept", "application/json")
                        .header(authHeader, authScheme.isEmpty() ? apiKey : authScheme + " " + apiKey);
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
            case 2 -> "SUCCESS: the endpoint accepted the request. Check ServiceNow for the new incident (and close it if it was a test).";
            case 3 -> "Redirected; check the url is the API address, not a sign-in page.";
            default -> switch (code) {
                case 400 -> "400 Bad Request: reached the service, but the payload isn't what it expects. Compare payload.json's field names/format with what the UiPath team gave you.";
                case 401 -> "401 Unauthorized: reached the service, but the key wasn't accepted. Check api_key, and auth_header / auth_scheme (e.g. Bearer vs X-API-Key).";
                case 403 -> "403 Forbidden: the key is valid but not allowed to run this, or your IP isn't allowed. Ask the UiPath team.";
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

    static Properties load(Path f) throws IOException {
        if (!Files.exists(f)) die("Missing " + f.toAbsolutePath() + " - copy uipath-test.properties.example to uipath-test.properties and fill it in.");
        Properties p = new Properties();
        try (var r = Files.newBufferedReader(f, StandardCharsets.UTF_8)) { p.load(r); }
        return p;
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
        if (v == null || v.isBlank() || v.contains("<")) die("Set " + k + " in uipath-test.properties");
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
