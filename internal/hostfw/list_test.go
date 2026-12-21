package hostfw

import (
	"context"
	"testing"
)

func TestListTables(t *testing.T) {
	f, err := listTables(context.Background(), []byte("table inet ec_firewall\ntable ip ec_nat\n\n"), func(_ context.Context, family, name string) ([]byte, error) {
		return []byte("table " + family + " " + name + " {\n}\n"), nil
	})
	if err != nil || len(f.Tables) != 2 || f.Tables[1].Family != "ip" || f.Tables[1].Rules != "table ip ec_nat {\n}" {
		t.Fatalf("%v %+v", err, f)
	}
}
