import java.net.*; import java.net.http.*;
public class Main { public static void main(String[] a) throws Exception {
  try { var c = HttpClient.newHttpClient();
    var r = c.send(HttpRequest.newBuilder(URI.create("https://store.steampowered.com/")).build(), HttpResponse.BodyHandlers.discarding());
    System.out.println("java " + r.statusCode()); }
  catch (Exception e) { System.out.println("java ERR " + e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage()).substring(0, Math.min(80, String.valueOf(e.getMessage()).length()))); } } }
