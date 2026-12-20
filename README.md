# EmergencyCompany

Ett bootbart USB-minne som bygger upp ett ransomware-drabbat företags kritiska IT från ett blankt papper. Se [CONTEXT.md](CONTEXT.md) för begreppen och [docs/plan.md](docs/plan.md) för planen.

För den som ska använda USB-minnet hos ett drabbat företag finns [handboken för teknikern](docs/handbok/README.md).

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
- `cmd/ec-export`: tar ut användare, grupper, DNS och DHCP ur företagets befintliga miljö i förväg (se [docs/export.md](docs/export.md))
- `internal/`: delade paket
- `docs/adr/`: arkitekturbeslut
