package gorm_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tekkamanendless/sqlite/driver/gorm/sqlite"
	"gorm.io/gorm"
)

func TestRegister(t *testing.T) {
	connectionString := "file:testdatabase.db?mode=memory"
	db, err := gorm.Open(sqlite.Open(connectionString), &gorm.Config{})
	require.NoError(t, err)
	require.NotNil(t, db)
}
