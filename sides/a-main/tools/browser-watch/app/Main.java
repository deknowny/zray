package example.capture;

import android.app.Activity;
import android.net.http.SslError;
import android.os.Bundle;
import android.os.Handler;
import android.util.Log;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** Opens the addresses of the "urls" extra one after another in the system WebView. */
public class Main extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        final WebView view = new WebView(this);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError error) {
                handler.proceed(); // the capture server's certificate is made on the spot
            }
        });
        setContentView(view);
        Log.i("capture", "webview " + WebView.getCurrentWebViewPackage().versionName);
        String[] urls = getIntent().getStringExtra("urls").split(",");
        Handler handler = new Handler(getMainLooper());
        for (int i = 0; i < urls.length; i++) {
            final String url = urls[i];
            handler.postDelayed(() -> view.loadUrl(url), 3000 + 2000L * i);
        }
    }
}
