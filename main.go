package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"filippo.io/age/plugin"
)

const usage = `Usage:
  age-plugin-lugh -recipient [-socket PATH]
  age-plugin-lugh -identity [-socket PATH]
  age-plugin-lugh -version

Options:
  -recipient   Print the native age1pq1... or age1tagpq1... recipient from the lugh KEM socket.
  -identity    Print an age identity pinned to the lugh KEM key.
  -socket PATH Use this lugh KEM UNIX socket (default: $AGE_LUGH_SOCK).
  -version     Print the version.

An identity generated without -socket uses AGE_LUGH_SOCK at runtime.
An identity generated with -socket embeds that socket path.

Examples:
  age-plugin-lugh -recipient
  age-plugin-lugh -identity > identity.txt
  age -r age1pq1... -o encrypted.age plaintext
  age -r age1tagpq1... -o encrypted.age plaintext
  age -e -i identity.txt -o encrypted.age plaintext
  age -e -j lugh -o encrypted.age plaintext
  age -d -i identity.txt -o plaintext encrypted.age
  age -d -j lugh -o plaintext encrypted.age`

// Version can be set at link time with -ldflags "-X main.Version=v0.1.0".
var Version string

func newPlugin() (*plugin.Plugin, error) {
	p, err := plugin.New(pluginName)
	if err != nil {
		return nil, err
	}
	p.HandleIdentity(newLughIdentity)
	p.HandleIdentityAsRecipient(newLughRecipientFromIdentity)
	return p, nil
}

func main() {
	p, err := newPlugin()
	if err != nil {
		fmt.Fprintf(os.Stderr, "age-plugin-lugh: %v\n", err)
		os.Exit(1)
	}
	p.RegisterFlags(nil)
	flag.Usage = func() { fmt.Fprintln(os.Stderr, usage) }

	recipientFlag := flag.Bool("recipient", false, "print the native age recipient")
	identityFlag := flag.Bool("identity", false, "print a pinned age identity")
	socketFlag := flag.String("socket", "", "lugh KEM UNIX socket path")
	versionFlag := flag.Bool("version", false, "print the version")
	flag.Parse()

	var pluginSet, socketSet bool
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "age-plugin":
			pluginSet = true
		case "socket":
			socketSet = true
		}
	})
	modes := 0
	for _, set := range [...]bool{pluginSet, *recipientFlag, *identityFlag, *versionFlag} {
		if set {
			modes++
		}
	}
	if flag.NArg() != 0 || modes > 1 || (socketSet && (pluginSet || *versionFlag)) {
		fmt.Fprintln(os.Stderr, "age-plugin-lugh: conflicting flags or unexpected arguments")
		flag.Usage()
		os.Exit(2)
	}
	if modes == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if pluginSet {
		os.Exit(p.Main())
	}
	if *versionFlag {
		version := Version
		if version == "" {
			if info, ok := debug.ReadBuildInfo(); ok {
				version = info.Main.Version
			}
		}
		fmt.Println(version)
		return
	}

	if err := printLughKey(*socketFlag, socketSet, *identityFlag); err != nil {
		fmt.Fprintf(os.Stderr, "age-plugin-lugh: %v\n", err)
		os.Exit(1)
	}
}

func printLughKey(socketPath string, socketSet, identity bool) error {
	if socketSet && socketPath == "" {
		return fmt.Errorf("-socket path must not be empty")
	}
	if identity && socketSet {
		if err := validateIdentitySocketPath(socketPath); err != nil {
			return err
		}
	}
	resolved, err := resolveSocketPath(socketPath)
	if err != nil {
		return err
	}
	client, err := dialLugh(resolved)
	if err != nil {
		return err
	}
	defer client.Close()

	key, err := client.FindKey(nil)
	if err != nil {
		return err
	}
	if !identity {
		if _, err := fmt.Fprintln(os.Stdout, key.Encoded); err != nil {
			return fmt.Errorf("failed to write recipient: %w", err)
		}
		return nil
	}

	var embedded string
	if socketSet {
		embedded = socketPath
	}
	payload, err := encodeIdentityPayload(key.Hash, embedded)
	if err != nil {
		return err
	}
	if socketSet {
		display := socketPath
		if strings.ContainsAny(display, "\r\n") {
			display = strconv.Quote(display)
		}
		if _, err := fmt.Fprintf(os.Stdout, "# socket: %s\n", display); err != nil {
			return fmt.Errorf("failed to write identity: %w", err)
		}
	}
	if _, err := fmt.Fprintf(os.Stdout, "# public key: %s\n%s\n", key.Encoded, plugin.EncodeIdentity(pluginName, payload)); err != nil {
		return fmt.Errorf("failed to write identity: %w", err)
	}
	return nil
}
