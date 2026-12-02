package main

import (
	"flag"
	"fmt"
	"os"

	"fiber-gateway-cpp/http2_harness/internal/clientcases"
	"fiber-gateway-cpp/http2_harness/internal/hpackverify"
	"fiber-gateway-cpp/http2_harness/internal/servercases"
)

func usage() {
	fmt.Fprintf(os.Stderr, "usage: h2harness <subcommand> [flags]\n")
	fmt.Fprintf(os.Stderr, "subcommands:\n")
	fmt.Fprintf(os.Stderr, "  server         Run programmable HTTP/2 Framer server case against fiber client\n")
	fmt.Fprintf(os.Stderr, "  client         Run programmable HTTP/2 Framer client case against fiber server\n")
	fmt.Fprintf(os.Stderr, "  hpack-verify   Verify Http2HpackDecoder/Encoder against http2jp/hpack-test-case\n")
}

func runServer(args []string) int {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	caseID := fs.String("case", "", "server case ID")
	listen := fs.String("listen", "127.0.0.1:0", "listen host:port")
	cert := fs.String("cert", "", "optional TLS certificate PEM")
	key := fs.String("key", "", "optional TLS private key PEM")
	timeout := fs.Int("timeout", 15, "timeout in seconds")
	outFile := fs.String("out", "", "optional path to write JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *caseID == "" {
		fmt.Fprintln(os.Stderr, "server requires --case")
		return 2
	}
	rep, err := servercases.Run(*caseID, *listen, *cert, *key, *timeout)
	if err != nil {
		rep.OK = false
		if rep.Detail == "" {
			rep.Detail = err.Error()
		} else {
			rep.Detail = rep.Detail + "; err=" + err.Error()
		}
	}
	if *outFile != "" {
		if f, ferr := os.Create(*outFile); ferr == nil {
			_ = servercases.WriteJSON(f, rep)
			_ = f.Close()
		}
	} else {
		_ = servercases.WriteJSON(os.Stdout, rep)
	}
	if err != nil || !rep.OK {
		return 1
	}
	return 0
}

func runClient(args []string) int {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	caseID := fs.String("case", "", "client case ID")
	target := fs.String("target", "", "target host:port")
	useTLS := fs.Bool("tls", false, "use TLS with ALPN h2")
	ca := fs.String("ca", "", "optional CA cert PEM")
	timeout := fs.Int("timeout", 15, "timeout in seconds")
	outFile := fs.String("out", "", "optional path to write JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *caseID == "" || *target == "" {
		fmt.Fprintln(os.Stderr, "client requires --case and --target")
		return 2
	}
	rep, err := clientcases.Run(*caseID, *target, *ca, *useTLS, *timeout)
	if err != nil {
		rep.OK = false
		if rep.Detail == "" {
			rep.Detail = err.Error()
		} else {
			rep.Detail = rep.Detail + "; err=" + err.Error()
		}
	}
	if *outFile != "" {
		if f, ferr := os.Create(*outFile); ferr == nil {
			_ = clientcases.WriteJSON(f, rep)
			_ = f.Close()
		}
	} else {
		_ = clientcases.WriteJSON(os.Stdout, rep)
	}
	if err != nil || !rep.OK {
		return 1
	}
	return 0
}

func runHpackVerify(args []string) int {
	fs := flag.NewFlagSet("hpack-verify", flag.ExitOnError)
	corpus := fs.String("corpus", "", "path to http2jp/hpack-test-case directory")
	probe := fs.String("probe", "", "path to http2_hpack_probe binary")
	outFile := fs.String("out", "", "optional path to write JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *corpus == "" || *probe == "" {
		fmt.Fprintln(os.Stderr, "hpack-verify requires --corpus and --probe")
		return 2
	}

	rep, err := hpackverify.Run(*corpus, *probe)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hpack-verify error: %v\n", err)
		return 1
	}

	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create report file: %v\n", err)
			return 1
		}
		if err := hpackverify.WriteJSON(f, rep); err != nil {
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "write report file: %v\n", err)
			return 1
		}
		_ = f.Close()
	} else {
		_ = hpackverify.WriteJSON(os.Stdout, rep)
	}

	if len(rep.Failures) > 0 {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		os.Exit(runServer(os.Args[2:]))
	case "client":
		os.Exit(runClient(os.Args[2:]))
	case "hpack-verify":
		os.Exit(runHpackVerify(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
