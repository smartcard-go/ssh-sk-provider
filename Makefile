UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    LIBEXT := dylib
else
    LIBEXT := so
endif

.PHONY: build test vet clean

build:
	go build -buildmode=c-shared -o libssh_sk_provider.$(LIBEXT) ./cmd/ssh-sk-provider

test:
	CGO_ENABLED=0 go test -v -count=1 .
	CGO_ENABLED=1 go test -v -race -count=1 ./...

vet:
	go vet ./...
	CGO_ENABLED=0 GOOS=darwin go vet .
	CGO_ENABLED=0 GOOS=windows go vet .

clean:
	rm -f libssh_sk_provider.so libssh_sk_provider.dylib libssh_sk_provider.dll libssh_sk_provider.h coverage.out
