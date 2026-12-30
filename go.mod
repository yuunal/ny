module agenv

go 1.26.0

require (
	github.com/go-ldap/ldap/v3 v3.4.15
	golang.org/x/sys v0.30.0
	golang.org/x/text v0.21.0
)

require (
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/go-asn1-ber/asn1-ber v1.5.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
)

replace golang.org/x/sys => github.com/golang/sys v0.30.0

replace golang.org/x/crypto => github.com/golang/crypto v0.31.0

replace golang.org/x/text => github.com/golang/text v0.21.0

replace golang.org/x/net => github.com/golang/net v0.33.0
