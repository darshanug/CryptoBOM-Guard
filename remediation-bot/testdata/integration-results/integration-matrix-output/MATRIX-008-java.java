// Finding: MATRIX-008
// Detected issue: Weak cipher suite detected
// Remediation: Disable weak cipher suites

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

        // Restrict TLS 1.2 cipher suites to approved strong suites.
        parameters.setCipherSuites(new String[]{
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        });

        // Apply the updated TLS parameters.
        socket.setSSLParameters(parameters);
    }
}
