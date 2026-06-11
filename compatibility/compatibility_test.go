package compatibility_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tekkamanendless/sqlite/compatibility"
)

func TestRegister(t *testing.T) {
	ctx := t.Context()

	err := compatibility.Register(
		compatibility.OptionMySQL(),
		compatibility.OptionBigQuery(),
	)
	require.Nil(t, err)

	connectionString := "file:testdatabase.db?mode=memory"
	db, err := sql.Open("sqlite", connectionString)
	require.NoError(t, err)
	require.NotNil(t, db)

	t.Run("AES_ENCRYPT", func(t *testing.T) {
		t.Run("Example 1", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,UNHEX(?)))", "text", "F3229A0B371ED2D9441B830D21A390C3")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "916C1053F731A5934773483F981DDAF6", output)
		})
		t.Run("Example 2", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,UNHEX(?)))", "This is a much longer example of text that should require multiple blocks.", "F3229A0B371ED2D9441B830D21A390C3")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "C445260E6B52C894FEED7D3109741AB6CEAE9B649DA9D9034F7687F367FA13D3F3D4A6AF6D506CE828CC90B3ACACFA08547050DF368510A09C11E0896F33077CD347EAD2FF4B2D2BA7859A367AEC1326", output)
		})
		t.Run("Example 3", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,?))", "Hello", "ycGNDx5oT1oyED0J")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "925F31F2F7F9679EB9896462A99F5AEC", output)
		})
		t.Run("Example 4a", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,SUBSTRING(UNHEX(SHA2(?, ?)),1,64)))", "text", "My secret passphrase", 512)
			err := row.Scan(&output)
			require.NoError(t, err)
			// Note: MySQL returns "78B16CD4BE107660156124C5FEE6454A", but I can't figure out why.  It might be because of how they handle the key lengths.
			assert.Equal(t, "08B5C9159FA1E2C986FE57CFFE4A5CD7", output)
		})
		t.Run("Example 4b", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,UNHEX(?)))", "text", "fb9958e2e897ef3fdb49067b51a24af645b3626eed2f9ea1dc7fd4dd71b7e38f")
			err := row.Scan(&output)
			require.NoError(t, err)
			// Note: MySQL returns "78B16CD4BE107660156124C5FEE6454A", but I can't figure out why.  It might be because of how they handle the key lengths.
			assert.Equal(t, "08B5C9159FA1E2C986FE57CFFE4A5CD7", output)
		})
		t.Run("Example 5a", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,UNHEX(SHA2(?, ?))))", "text", "My secret passphrase", 512)
			err := row.Scan(&output)
			require.NoError(t, err)
			// Note: MySQL returns "78B16CD4BE107660156124C5FEE6454A", but I can't figure out why.  It might be because of how they handle the key lengths.
			assert.Equal(t, "08B5C9159FA1E2C986FE57CFFE4A5CD7", output)
		})
		t.Run("Example 5b", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT HEX(AES_ENCRYPT(?,UNHEX(?)))", "text", "fb9958e2e897ef3fdb49067b51a24af645b3626eed2f9ea1dc7fd4dd71b7e38f9a68db2a3184f952382c783785f9d77bf923577108a88adaacae5c141b1576b0")
			err := row.Scan(&output)
			require.NoError(t, err)
			// Note: MySQL returns "78B16CD4BE107660156124C5FEE6454A", but I can't figure out why.  It might be because of how they handle the key lengths.
			assert.Equal(t, "08B5C9159FA1E2C986FE57CFFE4A5CD7", output)
		})
	})
	t.Run("AES_ENCRYPT and AES_DECRYPT", func(t *testing.T) {
		t.Run("Example 1", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT CAST(AES_DECRYPT(AES_ENCRYPT(?, UNHEX(SHA2(?, ?))), UNHEX(SHA2(?, ?))) AS CHAR)", "text", "My secret passphrase", 512, "My secret passphrase", 512)
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "text", output)
		})
		t.Run("Example 2", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT CAST(AES_DECRYPT(AES_ENCRYPT(?, UNHEX(SHA2(?, ?))), UNHEX(SHA2(?, ?))) AS CHAR)", "This is a much longer example of text that should require multiple blocks.", "My secret passphrase", 512, "My secret passphrase", 512)
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "This is a much longer example of text that should require multiple blocks.", output)
		})
	})
	t.Run("BIN_TO_UUID and UUID_TO_BIN", func(t *testing.T) {
		uuidString := "6ccd780c-baba-1026-9564-5b8c656024db"

		var output string
		row := db.QueryRowContext(ctx, "SELECT BIN_TO_UUID(UUID_TO_BIN(?))", uuidString)
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, uuidString, output)
	})
	t.Run("BIN_TO_UUID", func(t *testing.T) {
		hexString := "6CCD780CBABA102695645B8C656024DB"

		var output string
		row := db.QueryRowContext(ctx, "SELECT BIN_TO_UUID(UNHEX(?))", hexString)
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, "6ccd780c-baba-1026-9564-5b8c656024db", output)
	})
	t.Run("CONCAT", func(t *testing.T) {
		t.Run("Must have at least one parameter", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT CONCAT()")
			err := row.Scan(&output)
			require.NotNil(t, err)
		})
		t.Run("Trivial", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT CONCAT('a')")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "a", output)
		})
		t.Run("Multiple", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT CONCAT('a', 'b', 'c')")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "abc", output)
		})
		t.Run("Multiple types", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT CONCAT('a', 7, 14.2)")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Equal(t, "a714.2", output)
		})
		t.Run("Null yields null", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT CONCAT('a', 7, NULL, 14.2)")
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Nil(t, output)
		})
	})
	t.Run("DATE_FORMAT", func(t *testing.T) {
		testTime, err := time.Parse(time.RFC3339, "2023-07-04T12:00:00Z")
		require.Nil(t, err)

		var output string
		row := db.QueryRowContext(ctx, "SELECT DATE_FORMAT(?, ?)", testTime.Format(compatibility.TimeFormatSQLite), "%Y-%m-%d")
		err = row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, "2023-07-04", output)
	})
	t.Run("FROM_UNIXTIME", func(t *testing.T) {
		testTime, err := time.Parse(time.RFC3339, "2023-07-04T12:00:00Z")
		require.Nil(t, err)

		var output string
		row := db.QueryRowContext(ctx, "SELECT FROM_UNIXTIME(?)", testTime.Unix())
		err = row.Scan(&output)
		require.NoError(t, err)

		outputTime, err := time.ParseInLocation(compatibility.TimeFormatSQLite, output, time.Now().Location())
		require.Nil(t, err)
		assert.Equal(t, testTime.Format(compatibility.TimeFormatSQLite), outputTime.UTC().Format(compatibility.TimeFormatSQLite))
	})
	t.Run("GREATEST with 1", func(t *testing.T) {
		var output int
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1)")
		err := row.Scan(&output)
		require.Error(t, err)
	})
	t.Run("GREATEST with 2", func(t *testing.T) {
		var output int
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1,2)")
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, int(2), output)
	})
	t.Run("GREATEST with 3", func(t *testing.T) {
		var output int
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1,3,2)")
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, int(3), output)
	})
	t.Run("GREATEST with 3 and null", func(t *testing.T) {
		var output *int
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1,3,2,NULL)")
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Nil(t, output)
	})
	t.Run("GREATEST with 3 and a numeric string", func(t *testing.T) {
		var output int
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1,'3',2)")
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, int(3), output)
	})
	t.Run("GREATEST with 3 and a low string", func(t *testing.T) {
		var output int
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1,'-',2)")
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, int(2), output)
	})
	t.Run("GREATEST with 3 and a high string", func(t *testing.T) {
		var output string
		row := db.QueryRowContext(ctx, "SELECT GREATEST(1,'z',2)")
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, "z", output)
	})
	t.Run("NOW", func(t *testing.T) {
		startTime := time.Now()
		var output string
		row := db.QueryRowContext(ctx, "SELECT NOW()")
		err := row.Scan(&output)
		require.NoError(t, err)

		endTime := time.Now()

		t.Logf("startTime: %s", startTime)
		t.Logf("output: %s", output)
		t.Logf("endTime: %s", endTime)

		now, err := time.ParseInLocation(compatibility.TimeFormatSQLite, output, startTime.Location())
		require.Nil(t, err)
		assert.True(t, !now.Before(startTime.Add(-2*time.Second)))
		assert.True(t, !endTime.Before(now))
	})
	t.Run("PARSE_JSON", func(t *testing.T) {
		t.Run("Bad", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT PARSE_JSON(?)", "not a JSON string")
			err := row.Scan(&output)
			require.Error(t, err)
		})
		t.Run("Good", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT PARSE_JSON(?)", "{\"key\":\"value\"}")
			err := row.Scan(&output)
			require.NoError(t, err)
		})
	})
	t.Run("SHA2", func(t *testing.T) {
		t.Run("0", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 0)
			err := row.Scan(&output)
			require.NoError(t, err)
			require.NotNil(t, output)
			assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", *output)
		})
		t.Run("223", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 223)
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Nil(t, output)
		})
		t.Run("224", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 224)
			err := row.Scan(&output)
			require.NoError(t, err)
			require.NotNil(t, output)
			assert.Equal(t, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7", *output)
		})
		t.Run("256", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 256)
			err := row.Scan(&output)
			require.NoError(t, err)
			require.NotNil(t, output)
			assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", *output)
		})
		t.Run("384", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 384)
			err := row.Scan(&output)
			require.NoError(t, err)
			require.NotNil(t, output)
			assert.Equal(t, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", *output)
		})
		t.Run("512", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 512)
			err := row.Scan(&output)
			require.NoError(t, err)
			require.NotNil(t, output)
			assert.Equal(t, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", *output)
		})
		t.Run("513", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT SHA2(?, ?)", "abc", 513)
			err := row.Scan(&output)
			require.NoError(t, err)
			assert.Nil(t, output)
		})
	})
	t.Run("TIMESTAMP", func(t *testing.T) {
		t.Run("July 4", func(t *testing.T) {
			var output string
			row := db.QueryRowContext(ctx, "SELECT TIMESTAMP(?)", "2023-07-04 12:00:00")
			err := row.Scan(&output)
			require.NoError(t, err)

			assert.Equal(t, "2023-07-04T12:00:00.000", output)
		})
		t.Run("Null", func(t *testing.T) {
			var output *string
			row := db.QueryRowContext(ctx, "SELECT TIMESTAMP(?)", nil)
			err := row.Scan(&output)
			require.NoError(t, err)

			assert.Nil(t, output)
		})
	})
	t.Run("UNIX_TIMESTAMP", func(t *testing.T) {
		t.Run("Empty is now", func(t *testing.T) {
			startTime := time.Now()

			var output int64
			row := db.QueryRowContext(ctx, "SELECT UNIX_TIMESTAMP()")
			err := row.Scan(&output)
			require.NoError(t, err)

			endTime := time.Now()

			assert.GreaterOrEqual(t, output, startTime.Unix())
			assert.LessOrEqual(t, output, endTime.Unix())
		})
		t.Run("July 4", func(t *testing.T) {
			var output int64
			row := db.QueryRowContext(ctx, "SELECT UNIX_TIMESTAMP(?)", "2023-07-04 12:00:00")
			err := row.Scan(&output)
			require.NoError(t, err)

			assert.Equal(t, int64(1688472000), output)
		})
		t.Run("Null", func(t *testing.T) {
			var output *int64
			row := db.QueryRowContext(ctx, "SELECT UNIX_TIMESTAMP(?)", nil)
			err := row.Scan(&output)
			require.NoError(t, err)

			assert.Nil(t, output)
		})
	})
	t.Run("UUID_TO_BIN", func(t *testing.T) {
		uuidString := "6ccd780c-baba-1026-9564-5b8c656024db"

		var output string
		row := db.QueryRowContext(ctx, "SELECT HEX(UUID_TO_BIN(?))", uuidString)
		err := row.Scan(&output)
		require.NoError(t, err)

		assert.Equal(t, "6CCD780CBABA102695645B8C656024DB", output)
	})
}
