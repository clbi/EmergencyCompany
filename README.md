# EmergencyCompany

Ett bootbart USB-minne som bygger upp ett ransomware-drabbat företags kritiska IT från ett blankt papper. Se [CONTEXT.md](CONTEXT.md) för begreppen och [docs/plan.md](docs/plan.md) för planen.

## Utveckling

Kräver Go 1.24 och golangci-lint.

```sh
make test    # tester med race-detektor
make lint    # go vet och golangci-lint
make build   # statiska binärer i bin/
```

## Struktur

- `cmd/dirigent`: webb-GUI och planmotor
- `cmd/vardagent`: agenten på varje värd
- `internal/`: delade paket
- `docs/adr/`: arkitekturbeslut
