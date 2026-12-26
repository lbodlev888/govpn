package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/lbodlev888/govpn/client"
	"github.com/lbodlev888/govpn/config"
	"github.com/lbodlev888/govpn/crypto"
	"github.com/lbodlev888/govpn/server"
)

func main() {
	serverMode := flag.Bool("server", false, "Run in server mode")
	generateKey := flag.Bool("genkey", false, "Generate cryptographic keys")
	pubKey := flag.String("pubkey", "", "Get public key from private key")
	configFile := flag.String("config", "/etc/govpn/config.json", "Provide the path to configuration file")

	flag.Parse()

	if *generateKey {
		priv, err := crypto.GeneratePrivate()
		if err != nil {
			log.Println(err)
			return
		}
		fmt.Println("Private key: " + priv)
		return
	}

	if *pubKey != "" {
		pubkey, err := crypto.GetPublicKey(*pubKey)
		if err != nil {
			log.Println(err)
			return
		}
		fmt.Println("Public key: " + pubkey)
		return
	}

	if *configFile == "" {
		flag.Usage()
		log.Fatalln("Missing configuration file")
	}

	ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	rawConfig, err := os.ReadFile(*configFile)
	if err != nil {
		log.Println("Failed to read configuration file: " + err.Error())
		return
	}

	if *serverMode {
		var cfg config.ServerConfig
		if err := json.Unmarshal(rawConfig, &cfg); err != nil {
			log.Println("Failed to parse configuration: " + err.Error())
			return
		}

		if err := server.Init(cfg); err != nil {
			log.Println("ownvpn server: failed to init: " + err.Error())
			return
		}
		server.Run(ctx)
	} else {
		var cfg config.PeerConfig
		if err := json.Unmarshal(rawConfig, &cfg); err != nil {
			log.Println("Failed to parse configuration: " + err.Error())
			return
		}

		if err := client.Init(cfg, nil); err != nil {
			log.Println("ownvpn client: failed to init: " + err.Error())
			return
		}

		stats := make(chan client.State, 5)
		done := make(chan struct{})

		go func() {
			for st := range stats {
				log.Println("Status: " + st)
			}
			done <- struct{}{}
		}()

		client.Run(ctx, stats)
		close(stats)
		<-done
	}
}
