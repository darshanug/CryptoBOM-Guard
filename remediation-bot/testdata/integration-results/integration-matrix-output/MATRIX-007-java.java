// Finding: MATRIX-007
// Detected issue: TLS 1.1 enabled
// Remediation: Disable legacy TLS protocols

// CryptoBOM-Guard: Secure Java TLS Configuration

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

public class SecureTLSConfig {

    public static void configure(SSLSocket socket) {

        SSLParameters parameters = socket.getSSLParameters();

        // Allow modern TLS protocol versions only.
        parameters.setProtocols(
            new String[]{"TLSv1.3", "TLSv1.2"}
        );

        // Apply the updated TLS parameters.
        socket.setSSLParameters(parameters);
    }
}
