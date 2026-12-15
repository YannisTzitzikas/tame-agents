package acgov;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.awt.Desktop;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The demo GUI served by the Java engine (the same GUI and JSON API as {@code python -m demoapp}).
 *
 * <pre>
 *   mvn -q compile exec:java -Dexec.mainClass=acgov.DemoApp
 *   mvn -q compile exec:java -Dexec.mainClass=acgov.DemoApp "-Dexec.args=--port 8766 --no-browser"
 * </pre>
 *
 * API: GET /api/state; POST /api/reset {scenario}, /api/step, /api/run, /api/propose {raw},
 * /api/approve {request, approver}, /api/tick {minutes}, /api/suspend {operator}. Every POST answers
 * with the new state. For local demonstration only: it binds to localhost and holds one session.
 */
public final class DemoApp {
    private DemoSession session;

    public DemoApp(String scenarioId) {
        this.session = newSession(scenarioId != null ? scenarioId : (String) DemoSession.scenarioIndex().get(0).get("id"));
    }

    private static DemoSession newSession(String id) {
        return new DemoSession(id.equals("free") ? null : DemoSession.loadScenario(id));
    }

    /** One API call; the same routing as demoapp/server.py. */
    public synchronized Map<String, Object> handle(String method, String path, Map<String, Object> body) {
        DemoSession s = session;
        if (method.equals("GET") && path.equals("/api/state")) return s.snapshot();
        if (method.equals("GET") && path.equals("/api/queries")) return Json.obj("queries", DemoSession.queryIndex());
        if (method.equals("GET") && path.equals("/api/crm")) return s.crm();
        if (method.equals("POST") && path.equals("/api/sparql"))
            return s.sparql(String.valueOf(body.getOrDefault("query", "")));
        if (!method.equals("POST")) throw new IllegalArgumentException("unknown " + method + " " + path);
        switch (path) {
            case "/api/reset" -> {
                Object id = body.get("scenario");
                session = s = newSession(id != null && !id.toString().isEmpty() ? id.toString() : (String) s.scenario.get("id"));
            }
            case "/api/step" -> s.step();
            case "/api/run" -> s.runAll();
            case "/api/propose" -> s.free("propose", Json.obj("raw", String.valueOf(body.getOrDefault("raw", ""))));
            case "/api/approve" -> s.free("approve", Json.obj("request", require(body, "request"),
                    "approver", require(body, "approver")));
            case "/api/tick" -> s.free("tick", Json.obj("minutes",
                    ((Number) body.getOrDefault("minutes", 60)).intValue()));
            case "/api/suspend" -> s.free("suspend", Json.obj("operator", body.getOrDefault("operator", "Operator-Anna")));
            default -> throw new IllegalArgumentException("unknown " + path);
        }
        return s.snapshot();
    }

    private static Object require(Map<String, Object> body, String key) {
        Object v = body.get(key);
        if (v == null) throw new IllegalArgumentException("missing " + key);
        return v;
    }

    // ------------------------------------------------------------------ HTTP
    public HttpServer serve(int port) throws IOException {
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        http.createContext("/api/", this::api);
        http.createContext("/", DemoApp::staticFile);
        http.start();
        return http;
    }

    @SuppressWarnings("unchecked")
    private void api(HttpExchange ex) throws IOException {
        try (ex) {
            try {
                String text = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                Map<String, Object> body = text.isBlank() ? Map.of() : (Map<String, Object>) Json.parse(text);
                send(ex, 200, Json.write(handle(ex.getRequestMethod(), ex.getRequestURI().getPath(), body)), "application/json");
            } catch (RuntimeException e) {                        // bad input from the GUI user
                send(ex, 400, Json.write(Json.obj("error", e.getClass().getSimpleName() + ": " + e.getMessage())),
                        "application/json");
            }
        }
    }

    private static void staticFile(HttpExchange ex) throws IOException {
        try (ex) {
            String path = ex.getRequestURI().getPath();
            String name = path.equals("/") ? "index.html" : path.substring(1);
            if (!name.matches("[A-Za-z0-9_.-]+") || name.startsWith(".")) {
                send(ex, 404, "not found", "text/plain");
                return;
            }
            try (InputStream in = DemoApp.class.getClassLoader().getResourceAsStream("demoapp/web/" + name)) {
                if (in == null) {
                    send(ex, 404, "not found", "text/plain");
                    return;
                }
                String type = name.endsWith(".html") ? "text/html; charset=utf-8"
                        : name.endsWith(".js") ? "text/javascript; charset=utf-8"
                        : name.endsWith(".css") ? "text/css; charset=utf-8" : "application/octet-stream";
                send(ex, 200, in.readAllBytes(), type);
            }
        }
    }

    private static void send(HttpExchange ex, int code, String body, String type) throws IOException {
        send(ex, code, body.getBytes(StandardCharsets.UTF_8), type);
    }

    private static void send(HttpExchange ex, int code, byte[] body, String type) throws IOException {
        ex.getResponseHeaders().set("Content-Type", type);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(code, body.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(body);
        }
    }

    public static void main(String[] args) throws Exception {
        int port = 8765;
        String scenario = null;
        boolean browser = true;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--port" -> port = Integer.parseInt(args[++i]);
                case "--scenario" -> scenario = args[++i];
                case "--no-browser" -> browser = false;
                default -> throw new IllegalArgumentException("usage: DemoApp [--port N] [--scenario ID] [--no-browser]");
            }
        }
        new DemoApp(scenario).serve(port);
        String url = "http://localhost:" + port + "/";
        System.out.println("TAME demo app (Java engine) at " + url + "   (Ctrl+C to stop)");
        if (browser && Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
            Desktop.getDesktop().browse(URI.create(url));
        }
        Thread.currentThread().join();                        // serve until killed
    }
}
