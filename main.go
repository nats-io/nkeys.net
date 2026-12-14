package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/nats-io/nkeys"
	"io"
	"log"
	"nats.io/nkeys.net/nkTestGen"
)

func main() {
	println("Generating test data...")

	testData := nkTestGen.TestData{
		XKeys:        generateXKeyTestData(nkeys.AlgX25519, 100),
		XKeysPQ:      generateXKeyTestData(nkeys.AlgXWingMLDSA44, 8),
		PQSignatures: generatePQSignTestData(),
	}

	jsonData, err := json.MarshalIndent(testData, "", "  ")
	if err != nil {
		log.Fatal("Error marshaling to JSON:", err)
	}

	fmt.Print(string(jsonData))

	println("bye")
}

func generateXKeyTestData(alg nkeys.Alg, count int) []nkTestGen.XKeysTestData {
	var data []nkTestGen.XKeysTestData

	for i := 0; i < count; i++ {
		kp1, seed1, pk1 := generateKeys(nkeys.PrefixByteCurve, alg)
		kp2, seed2, pk2 := generateKeys(nkeys.PrefixByteCurve, alg)

		// Generate random data with length upto ~10KB
		randomData := make([]byte, 1+(i*100))
		_, err := io.ReadFull(rand.Reader, randomData[:])
		if err != nil {
			log.Fatal("Error generating random data:", err)
		}

		seal, err := kp1.Seal(randomData, pk2)
		if err != nil {
			log.Fatal("Error sealing:", err)
		}

		open, err := kp2.Open(seal, pk1)
		if err != nil {
			log.Fatal("Error opening:", err)
		}

		data = append(data, nkTestGen.XKeysTestData{
			Seed1:      string(seed1),
			PK1:        pk1,
			Text:       base64.StdEncoding.EncodeToString(randomData),
			CypherText: base64.StdEncoding.EncodeToString(seal),
			OpenText:   base64.StdEncoding.EncodeToString(open),
			Seed2:      string(seed2),
			PK2:        pk2,
		})
	}

	return data
}

func generatePQSignTestData() []nkTestGen.PQSignTestData {
	var data []nkTestGen.PQSignTestData

	contexts := []string{"", nkeys.ContextClientAuthNonceV1, nkeys.ContextLeafAuthNonceV1, nkeys.ContextProxyAuthNonceV1}

	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		for i, context := range contexts {
			kp, seed, pk := generateKeys(nkeys.PrefixByteUser, alg)

			id, err := kp.ID()
			if err != nil {
				log.Fatal("Error getting ID:", err)
			}

			randomData := make([]byte, 1+(i*100))
			_, err = io.ReadFull(rand.Reader, randomData[:])
			if err != nil {
				log.Fatal("Error generating random data:", err)
			}

			sig, err := kp.SignWithContext(randomData, context)
			if err != nil {
				log.Fatal("Error signing:", err)
			}

			err = kp.VerifyWithContext(randomData, sig, context)
			if err != nil {
				log.Fatal("Error verifying:", err)
			}

			data = append(data, nkTestGen.PQSignTestData{
				Alg:       int(alg),
				Seed:      string(seed),
				PK:        pk,
				ID:        id,
				Context:   context,
				Text:      base64.StdEncoding.EncodeToString(randomData),
				Signature: base64.StdEncoding.EncodeToString(sig),
			})
		}
	}

	return data
}

func generateKeys(prefix nkeys.PrefixByte, alg nkeys.Alg) (nkeys.KeyPair, []byte, string) {
	kp, err := nkeys.CreatePairWithAlg(prefix, alg)
	if err != nil {
		log.Fatal("Error generating keys:", err)
	}

	seed, err := kp.Seed()
	if err != nil {
		log.Fatal("Error generating keys:", err)
	}

	pk, err := kp.PublicKey()
	if err != nil {
		log.Fatal("Error generating keys:", err)
	}

	return kp, seed, pk
}
