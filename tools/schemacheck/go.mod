module github.com/cordanaLLM/praetor/tools/schemacheck

go 1.27.4

toolchain go1.27.5

require (
	github.com/cordanaLLM/praetor v0.0.0
	github.com/pelletier/go-toml/v2 v2.4.3
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/go-viper/mapstructure/v2 v2.6.0 // indirect
	github.com/tekmora/epitrop v0.3.0-rc.1 // indirect
	github.com/yuin/goldmark v1.8.8 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/cordanaLLM/praetor => ../..
