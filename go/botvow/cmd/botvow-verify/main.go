// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Command botvow-verify checks a BotVow receipt or a purchase mandate offline.
//
//	go run ./cmd/botvow-verify verify receipt.json
//	go run ./cmd/botvow-verify verify receipt.json --head HEX
//	go run ./cmd/botvow-verify check-mandate mandate.json result.json
package main

import (
	"fmt"
	"os"

	botvow "github.com/Santiago1971/botvow/go/botvow"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify verify <chain.json> [--head HEX]")
		fmt.Fprintln(os.Stderr, "       botvow-verify check-mandate <mandate.json> [result.json]")
		return 2
	}
	switch args[0] {
	case "verify":
		return cmdVerify(args[1:])
	case "check-mandate":
		return cmdCheckMandate(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		return 2
	}
}

func cmdVerify(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify verify <chain.json> [--head HEX]")
		return 2
	}
	path := args[0]
	head := ""
	if len(args) == 3 && args[1] == "--head" {
		head = args[2]
	} else if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify verify <chain.json> [--head HEX]")
		return 2
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	result, err := botvow.VerifyChainHead(data, head)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if !result.OK {
		fmt.Println("REJECTED")
		for _, e := range result.Errors {
			fmt.Println(" - " + e)
		}
		return 1
	}
	fmt.Println("VERIFY OK")
	if result.Head != "" {
		fmt.Println("head " + result.Head)
	}
	if result.HeadHash != "" && result.AsOfTS != "" {
		short := result.HeadHash
		if len(short) > 8 {
			short = short[:8]
		}
		fmt.Printf("valid through seq %d (as of %s, head %s)\n", result.ValidThroughSeq, result.AsOfTS, short)
	}
	for _, rev := range result.Revocations {
		fmt.Printf("revocation seq %d kid %s\n", rev.Seq, rev.Kid)
	}
	return 0
}

func cmdCheckMandate(args []string) int {
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify check-mandate <mandate.json> [result.json]")
		return 2
	}
	mandate, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	var result []byte
	if len(args) == 2 {
		result, err = os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	}
	checked, err := botvow.CheckMandate(mandate, result)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if !checked.OK {
		fmt.Println("REJECTED")
		for _, e := range checked.Errors {
			fmt.Println(" - " + e)
		}
		return 1
	}
	fmt.Println("MANDATE OK")
	return 0
}
