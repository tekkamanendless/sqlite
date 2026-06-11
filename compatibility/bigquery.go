package compatibility

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"

	"modernc.org/sqlite"
)

// OptionBigQuery registers the BigQuery compatibility functions.
func OptionBigQuery() Option {
	return func(config *RegisterConfig) {
		functions := []Function{
			{
				Name: "PARSE_JSON",
				Implementation: sqlite.FunctionImpl{
					NArgs: 1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						var input []byte
						switch v := args[0].(type) {
						case string:
							input = []byte(v)
						default:
							return nil, fmt.Errorf("PARSE_JSON: invalid parameter type for arg 1: [%T]", v)
						}

						var rawMessage json.RawMessage
						err := json.Unmarshal(input, &rawMessage)
						if err != nil {
							return nil, fmt.Errorf("PARSE_JSON: could not unmarshal input: %w", err)
						}

						return string(rawMessage), nil
					},
				},
			},
		}
		config.Functions = append(config.Functions, functions...)
	}
}
