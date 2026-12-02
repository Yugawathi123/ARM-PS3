// Runs the Android app's own compiled engine (threat.* classes from the MyApplication debug build)
// on the desktop JVM, so the harness compares Python against the exact code that ships in the APK.
//
// Usage: java -cp <kotlin classes>:<kotlin-stdlib.jar>:<org.json.jar>:<this dir> KotlinRunner <assets dir>
// stdin : one JSON object per line with "id" and "text"
// stdout: one JSON object per line with the app's verdict, score, signals and model probabilities
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.json.*;
import threat.*;

public class KotlinRunner {
    public static void main(String[] args) throws Exception {
        Path dir = Paths.get(args[0]);
        PublicSuffix psl = new PublicSuffix(Files.readAllLines(dir.resolve("public_suffixes.txt")));
        Rules rules = new Rules(psl);
        UrlFeatures uf = new UrlFeatures(psl);
        UrlModel url = new UrlModel(new String(Files.readAllBytes(dir.resolve("url_model.json")), StandardCharsets.UTF_8), uf);
        SmsModel sms = new SmsModel(Files.newInputStream(dir.resolve("sms_model.bin")));
        Whitelist wl = new Whitelist(Files.readAllLines(dir.resolve("whitelist_domains.txt")), rules);
        Analyzer an = new Analyzer(url, sms, wl, rules);

        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(System.out, true, "UTF-8");
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) continue;
            JSONObject c = new JSONObject(line);
            String text = c.getString("text");
            Analyzer.Analysis a = an.analyze(text);
            JSONObject o = new JSONObject();
            o.put("id", c.getString("id"));
            o.put("verdict", a.getVerdict());
            o.put("score", a.getScore());
            o.put("reason", a.getReason());
            o.put("input_type", a.getInputType());
            o.put("urls", new JSONArray(a.getUrls()));
            o.put("signals", new JSONArray(a.getSignals()));
            o.put("sms_threshold", sms.getThreshold());
            o.put("url_threshold", url.getThreshold());
            // the app scores the normalised text; Analyzer does not expose it, so score raw text too
            o.put("sms_prob_raw_text", sms.probability(text));
            JSONObject up = new JSONObject();
            for (String u : a.getUrls()) {
                try { up.put(u, url.probability(u)); } catch (RuntimeException e) { up.put(u, "error: " + e); }
            }
            o.put("url_probs", up);
            o.put("template", Explainer.INSTANCE.templateExplanation(a.evidence()));
            out.println(o.toString());
        }
    }
}
