package fakedb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ahmedbaig/go-backend-db"
)

var errUnsupported = errors.New("fakedb: unsupported")

func New() *DB {
	return &DB{
		tables: map[string][]row{},
		nextID: map[string]int64{},
		unique: map[string][][]string{
			"users":                 {{"email"}},
			"password_credentials":  {{"user_id"}},
			"auth_identities":       {{"provider", "subject"}},
			"auth_passkeys":         {{"credential_id"}},
			"auth_webauthn_handles": {{"user_id"}, {"handle"}},
		},
		serial: map[string]bool{"users": true, "auth_identities": true, "auth_passkeys": true},
	}
}

func (d *DB) Client() *db.Client { return db.NewClientWith(d) }

func (d *DB) Set(table string, where map[string]any, changes map[string]any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.tables[table] {
		if matches(r, where) {
			for k, v := range changes {
				r[k] = v
			}
		}
	}
}

func normalize(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func condition(val any, c db.Condition) (bool, error) {
	got := fmt.Sprint(val)
	for op, raw := range c {
		want := fmt.Sprint(normalize(raw))
		var ok bool
		switch op {
		case db.OpEq:
			ok = got == want
		case db.OpNe:
			ok = got != want
		case db.OpContains:
			ok = strings.Contains(got, want)
		case db.OpStartsWith:
			ok = strings.HasPrefix(got, want)
		default:
			return false, fmt.Errorf("%w: %s", errUnsupported, op)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

func match(r row, w db.Where) (bool, error) {
	if w.Not != nil {
		return false, errUnsupported
	}
	for f, c := range w.Fields {
		ok, err := condition(r[f], c)
		if err != nil || !ok {
			return false, err
		}
	}
	for _, sub := range w.And {
		ok, err := match(r, sub)
		if err != nil || !ok {
			return false, err
		}
	}
	if len(w.Or) == 0 {
		return true, nil
	}
	for _, sub := range w.Or {
		ok, err := match(r, sub)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func filter(rows []row, w db.Where) ([]row, error) {
	out := []row{}
	for _, r := range rows {
		ok, err := match(r, w)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, r)
		}
	}
	return out, nil
}

func page(rows []row, p db.Params) []row {
	if len(p.OrderBy) > 0 {
		o := p.OrderBy[0]
		sort.SliceStable(rows, func(i, j int) bool {
			a, b := fmt.Sprint(rows[i][o.Field]), fmt.Sprint(rows[j][o.Field])
			if x, err := strconv.ParseFloat(a, 64); err == nil {
				if y, err := strconv.ParseFloat(b, 64); err == nil {
					if o.Direction == db.Desc {
						return x > y
					}
					return x < y
				}
			}
			if o.Direction == db.Desc {
				return a > b
			}
			return a < b
		})
	}
	if p.Skip > 0 {
		if p.Skip >= len(rows) {
			return []row{}
		}
		rows = rows[p.Skip:]
	}
	if p.Take != nil && *p.Take < len(rows) {
		rows = rows[:*p.Take]
	}
	return rows
}

func matches(r row, where map[string]any) bool {
	for k, v := range where {
		if fmt.Sprint(r[k]) != fmt.Sprint(v) {
			return false
		}
	}
	return true
}

func decodeRows(raw json.RawMessage) ([]row, error) {
	var many []row
	if err := json.Unmarshal(raw, &many); err == nil {
		return many, nil
	}
	var one row
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, err
	}
	return []row{one}, nil
}

func result(v any) (db.Result, error) {
	b, err := json.Marshal(v)
	return db.Result{Data: b}, err
}

func counted(n int) db.Result {
	c := int64(n)
	return db.Result{Count: &c}
}

func (d *DB) insert(table string, r row) (row, error) {
	for _, group := range d.unique[table] {
		for _, existing := range d.tables[table] {
			same := true
			for _, f := range group {
				if fmt.Sprint(existing[f]) != fmt.Sprint(r[f]) {
					same = false
					break
				}
			}
			if same {
				return nil, db.ErrConflict
			}
		}
	}
	if id, ok := r["id"]; !ok || id == nil || fmt.Sprint(id) == "0" {
		if d.serial[table] {
			d.nextID[table]++
			r["id"] = float64(d.nextID[table])
		}
	}
	d.tables[table] = append(d.tables[table], r)
	return r, nil
}

func (d *DB) query(q db.Query) (db.Result, error) {
	rows := d.tables[q.Service]
	hits, err := filter(rows, q.Params.Where)
	if err != nil {
		return db.Result{}, err
	}
	switch q.Method {
	case db.FindOne, db.FindFirst:
		hits = page(hits, db.Params{OrderBy: q.Params.OrderBy})
		if len(hits) == 0 {
			return db.Result{}, db.ErrNotFound
		}
		return result(hits[0])
	case db.FindMany:
		return result(page(hits, q.Params))
	case db.Count:
		return counted(len(hits)), nil
	case db.Create, db.CreateMany:
		in, err := decodeRows(q.Params.Data)
		if err != nil {
			return db.Result{}, err
		}
		var last row
		for _, r := range in {
			if last, err = d.insert(q.Service, r); err != nil {
				return db.Result{}, err
			}
		}
		if q.Method == db.CreateMany {
			return counted(len(in)), nil
		}
		return result(last)
	case db.Update:
		var changes row
		if err := json.Unmarshal(q.Params.Data, &changes); err != nil {
			return db.Result{}, err
		}
		if len(hits) == 0 {
			return db.Result{}, db.ErrNotFound
		}
		for k, v := range changes {
			hits[0][k] = v
		}
		return result(hits[0])
	case db.UpdateMany:
		var changes row
		if err := json.Unmarshal(q.Params.Data, &changes); err != nil {
			return db.Result{}, err
		}
		for _, r := range hits {
			for k, v := range changes {
				r[k] = v
			}
		}
		return counted(len(hits)), nil
	case db.Upsert:
		var create, changes row
		if err := json.Unmarshal(q.Params.Create, &create); err != nil {
			return db.Result{}, err
		}
		if err := json.Unmarshal(q.Params.Data, &changes); err != nil {
			return db.Result{}, err
		}
		key := map[string]any{}
		for _, f := range q.Params.Conflict {
			key[f] = create[f]
		}
		for _, r := range rows {
			if matches(r, key) {
				for k, v := range changes {
					r[k] = v
				}
				return result(r)
			}
		}
		r, err := d.insert(q.Service, create)
		if err != nil {
			return db.Result{}, err
		}
		return result(r)
	case db.Delete, db.DeleteMany:
		if q.Method == db.Delete && len(hits) == 0 {
			return db.Result{}, db.ErrNotFound
		}
		if q.Method == db.Delete {
			hits = hits[:1]
		}
		kept := rows[:0:0]
		for _, r := range rows {
			if !slices.ContainsFunc(hits, func(h row) bool { return sameRow(h, r) }) {
				kept = append(kept, r)
			}
		}
		d.tables[q.Service] = kept
		if q.Method == db.Delete {
			return result(hits[0])
		}
		return counted(len(hits)), nil
	}
	return db.Result{}, fmt.Errorf("%w: %s", errUnsupported, q.Method)
}

func (d *DB) Query(_ context.Context, q db.Query) (db.Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.query(q)
}

func (d *DB) Transaction(_ context.Context, tx db.Transaction) (db.TransactionResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out db.TransactionResult
	for _, q := range tx.Queries {
		r, err := d.query(q)
		if err != nil {
			return db.TransactionResult{}, err
		}
		out.Results = append(out.Results, r)
	}
	return out, nil
}

func (d *DB) Capabilities(context.Context) (db.Capabilities, error) { return db.Capabilities{}, nil }

func (d *DB) KV(context.Context, string, db.KVOp, db.KVRequest) (db.KVResult, error) {
	return db.KVResult{}, errUnsupported
}

func (d *DB) Docs(context.Context, string, string, db.DocsOp, db.DocsRequest) (db.DocsResult, error) {
	return db.DocsResult{}, errUnsupported
}

func (d *DB) Track(context.Context, string, db.TrackRequest) (db.TrackResult, error) {
	return db.TrackResult{}, errUnsupported
}

func (d *DB) DAU(context.Context, string, string, string) ([]db.DAUPoint, error) {
	return nil, errUnsupported
}

func sameRow(a, b row) bool { return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer() }
