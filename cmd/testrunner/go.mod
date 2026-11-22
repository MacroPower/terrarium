module go.jacobcolvin.com/terrarium/cmd/testrunner

go 1.26.0

require (
	github.com/miekg/dns v1.1.72
	github.com/stretchr/testify v1.12.1
	go.jacobcolvin.com/terrarium v0.7.0
)

require (
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/tools v0.52.0 // indirect
)

replace go.jacobcolvin.com/terrarium => ../..
