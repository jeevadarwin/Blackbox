package main

import (
	"flag"
	"fmt"
	"os"

	"blackbox/internal/testserver"
)

func main() {
	httpPort := flag.String("port", "8080", "port for HTTP listener")
	httpsPort := flag.String("https-port", "8443", "port for clean HTTPS listener")
	untrustedPort := flag.String("untrusted-port", "8444", "port for untrusted HTTPS listener")
	expiredPort := flag.String("expired-port", "8445", "port for expired HTTPS listener")
	caPath := flag.String("ca-path", "./internal/testserver/ca.pem", "path to save generated CA PEM file")
	flag.Parse()

	srv, err := testserver.NewServerConfig(":"+*httpPort, ":"+*httpsPort, ":"+*untrustedPort, ":"+*expiredPort, *caPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to configure test server: %v\n", err)
		os.Exit(1)
	}

	if err := srv.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
