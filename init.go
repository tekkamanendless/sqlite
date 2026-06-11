package sqlite

import (
	"fmt"

	"github.com/tekkamanendless/sqlite/compatibility"
	_ "modernc.org/sqlite"
)

// init registers all of the compatibility functions.
func init() {
	err := compatibility.Register(
		compatibility.OptionMySQL(),
		compatibility.OptionBigQuery(),
	)
	if err != nil {
		panic(fmt.Errorf("could not register SQLite3 compatibility functions: [%T] %v", err, err))
	}
}
