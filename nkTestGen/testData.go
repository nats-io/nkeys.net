package nkTestGen

type TestData struct {
	XKeys        []XKeysTestData  `json:"xkeys"`
	XKeysPQ      []XKeysTestData  `json:"xkeys_pq"`
	PQSignatures []PQSignTestData `json:"pq_signatures"`
}

type XKeysTestData struct {
	Seed1      string `json:"seed1"`
	PK1        string `json:"pk1"`
	Text       string `json:"text"`
	CypherText string `json:"cypher_text"`
	OpenText   string `json:"open_text"`
	Seed2      string `json:"seed2"`
	PK2        string `json:"pk2"`
}

type PQSignTestData struct {
	Alg       int    `json:"alg"`
	Seed      string `json:"seed"`
	PK        string `json:"pk"`
	ID        string `json:"id"`
	Context   string `json:"context"`
	Text      string `json:"text"`
	Signature string `json:"signature"`
}
