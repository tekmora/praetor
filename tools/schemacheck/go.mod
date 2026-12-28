module github.com/cordanaLLM/praetor/tools/schemacheck

go 1.27

toolchain go1.27.5

require (
	github.com/cordanaLLM/praetor v0.0.0
	github.com/pelletier/go-toml/v2 v2.4.3
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/yuin/goldmark v1.8.8 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace github.com/cordanaLLM/praetor => ../..
