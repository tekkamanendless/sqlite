package compatibility

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql/driver"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"modernc.org/sqlite"
)

const (
	TimeFormatMySQL  = "2006-01-02 15:04:05"
	TimeFormatSQLite = "2006-01-02T15:04:05.000"
)

// OptionMySQL registers the MySQL compatibility functions.
func OptionMySQL() Option {
	return func(config *RegisterConfig) {
		functions := []Function{
			{
				Name: "AES_DECRYPT",
				Implementation: sqlite.FunctionImpl{
					NArgs: 2,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						var input []byte
						switch v := args[0].(type) {
						case []byte:
							input = v
						case string:
							input = []byte(v)
						default:
							return nil, fmt.Errorf("AES_DECRYPT: invalid parameter type for arg 1: [%T]", v)
						}
						var key []byte
						switch v := args[1].(type) {
						case []byte:
							key = v
						case string:
							key = []byte(v)
						default:
							return nil, fmt.Errorf("AES_DECRYPT: invalid parameter type for arg 2: [%T]", v)
						}
						if len(key) > 32 {
							key = key[0:32]
						}

						c, err := aes.NewCipher(key)
						if err != nil {
							return nil, fmt.Errorf("AES_DECRYPT: could not create cipher: %w", err)
						}
						output := make([]byte, len(input))

						bs := c.BlockSize()
						output2 := output
						for len(input) > 0 {
							c.Decrypt(output2, input[:bs])
							input = input[bs:]
							output2 = output2[bs:]
						}
						output, err = pkcs7strip(output, c.BlockSize())
						if err != nil {
							return nil, fmt.Errorf("AES_DECRYPT: could not strip padding: %w", err)
						}
						return output, nil
					},
				},
			},
			{
				Name: "AES_ENCRYPT",
				Implementation: sqlite.FunctionImpl{
					NArgs: 2,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						var input []byte
						switch v := args[0].(type) {
						case []byte:
							input = v
						case string:
							input = []byte(v)
						default:
							return nil, fmt.Errorf("AES_ENCRYPT: invalid parameter type for arg 1: [%T]", v)
						}
						var key []byte
						switch v := args[1].(type) {
						case []byte:
							key = v
						case string:
							key = []byte(v)
						default:
							return nil, fmt.Errorf("AES_ENCRYPT: invalid parameter type for arg 2: [%T]", v)
						}
						if len(key) > 32 {
							key = key[0:32]
						}

						c, err := aes.NewCipher(key)
						if err != nil {
							return nil, fmt.Errorf("AES_ENCRYPT: could not create cipher: %w", err)
						}
						input, err = pkcs7pad(input, c.BlockSize())
						if err != nil {
							return nil, fmt.Errorf("AES_ENCRYPT: could not pad input: %w", err)
						}

						output := make([]byte, len(input))

						bs := c.BlockSize()
						output2 := output
						for len(input) > 0 {
							c.Encrypt(output2, input[:bs])
							input = input[bs:]
							output2 = output2[bs:]
						}

						return output, nil
					},
				},
			},
			{
				Name: "BIN_TO_UUID",
				Implementation: sqlite.FunctionImpl{
					NArgs: 1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						if args[0] == nil {
							return nil, nil
						}

						var input []byte
						switch v := args[0].(type) {
						case []byte:
							input = v
						case string:
							input = []byte(v)
						default:
							return nil, fmt.Errorf("BIN_TO_UUID: invalid parameter type: %T", v)
						}
						newUUID, err := uuid.FromBytes(input)
						if err != nil {
							return nil, fmt.Errorf("BIN_TO_UUID: could not parse UUID: %w", err)
						}
						return newUUID.String(), nil
					},
				},
			},
			{
				Name: "CONCAT",
				Implementation: sqlite.FunctionImpl{
					NArgs: -1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						if len(args) == 0 {
							return nil, fmt.Errorf("CONCAT: incorrect parameter count: %d", len(args))
						}

						var output string
						for _, arg := range args {
							if arg == nil {
								return nil, nil
							}
							switch v := arg.(type) {
							case []byte:
								output += string(v)
							case string:
								output += v
							default:
								output += fmt.Sprintf("%v", v)
							}
						}
						return output, nil
					},
				},
			},
			{
				Name: "DATE_FORMAT",
				Implementation: sqlite.FunctionImpl{
					NArgs: 2,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						dateString := fmt.Sprintf("%v", args[0])
						format := fmt.Sprintf("%v", args[1])

						var date time.Time
						var err error
						for _, timeFormat := range []string{TimeFormatMySQL, TimeFormatSQLite} {
							date, err = time.ParseInLocation(timeFormat, dateString, time.UTC)
							if err == nil {
								break
							}
						}
						if err != nil {
							return nil, fmt.Errorf("DATE_FORMAT: could not parse input: %w", err)
						}

						// See: https://dev.mysql.com/doc/refman/8.0/en/date-and-time-functions.html#function_date-format
						specifierMap := map[string]string{
							"%a": "Mon",
							"%b": "Jan",
							"%c": "1",
							// "%D": Unsupported
							"%d": "02",
							"%e": "2",
							"%f": "999999",
							"%H": "15",
							"%h": "03",
							"%I": "03",
							"%i": "04",
							"%j": "002",
							"%k": "15",
							"%l": "3",
							"%M": "January",
							"%m": "01",
							"%p": "PM",
							"%r": "03:04:05PM",
							"%S": "05",
							"%s": "05",
							"%T": "15:04:05",
							// "%U": Unsupported
							// "%u": Unsupported
							// "%V": Unsupported
							// "%v": Unsupported
							"%W": "Monday",
							// "%w": Unsupported
							// "%X": Unsupported
							// "%x": Unsupported
							"%Y": "2006",
							"%y": "06",
							"%%": "%",
						}

						for specifier, value := range specifierMap {
							format = strings.ReplaceAll(format, specifier, value)
						}

						output := date.Format(format)
						return output, nil
					},
				},
			},
			{
				Name: "FROM_UNIXTIME",
				Implementation: sqlite.FunctionImpl{
					NArgs: 1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						input := fmt.Sprintf("%v", args[0])
						seconds, err := strconv.ParseInt(input, 10, 64)
						if err != nil {
							return nil, fmt.Errorf("FROM_UNIXTIME: could not parse input: %w", err)
						}
						value := time.Unix(seconds, 0)
						output := value.Format(TimeFormatSQLite)
						return output, nil
					},
				},
			},
			{
				Name: "GREATEST",
				Implementation: sqlite.FunctionImpl{
					NArgs: -1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						if len(args) < 2 {
							return nil, fmt.Errorf("GREATEST: incorrect parameter count: %d", len(args))
						}

						// Return NULL if any value is NULL.
						for _, arg := range args {
							if arg == nil {
								return nil, nil
							}
						}

						// Try 1: as floats
						{
							var output float64
							outputSet := false
							giveUp := false
							for _, arg := range args {
								switch v := arg.(type) {
								case string:
									f, err := strconv.ParseFloat(v, 64)
									if err != nil {
										giveUp = true
									}
									if !outputSet || f > output {
										output = f
										outputSet = true
									}
								case int64:
									f := float64(v)
									if !outputSet || f > output {
										output = f
										outputSet = true
									}
								case float64:
									f := float64(v)
									if !outputSet || f > output {
										output = f
										outputSet = true
									}
								default:
									giveUp = true
								}

								if giveUp {
									break
								}
							}

							if !giveUp {
								return output, nil
							}
						}

						// Try 2: as strings
						{
							var output string
							outputSet := false
							for _, arg := range args {
								v := fmt.Sprintf("%v", arg)
								if !outputSet || strings.Compare(v, output) > 0 {
									output = v
									outputSet = true
								}
							}

							return output, nil
						}
					},
				},
			},
			{
				Name: "NOW",
				Implementation: sqlite.FunctionImpl{
					NArgs: 0,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						output := time.Now().Format(TimeFormatSQLite)
						return output, nil
					},
				},
			},
			{
				Name: "SHA2",
				Implementation: sqlite.FunctionImpl{
					NArgs: 2,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						input, okay := args[0].(string)
						if !okay {
							return nil, fmt.Errorf("SHA2: incorrect type for argument 1 (expected string; got %T)", args[0])
						}
						bits, okay := args[1].(int64)
						if !okay {
							return nil, fmt.Errorf("SHA2: incorrect type for argument 2 (expected integer; got %T)", args[1])
						}

						switch bits {
						case 0:
							return fmt.Sprintf("%x", sha256.Sum256([]byte(input))), nil
						case 224:
							return fmt.Sprintf("%x", sha256.Sum224([]byte(input))), nil
						case 256:
							return fmt.Sprintf("%x", sha256.Sum256([]byte(input))), nil
						case 384:
							return fmt.Sprintf("%x", sha512.Sum384([]byte(input))), nil
						case 512:
							return fmt.Sprintf("%x", sha512.Sum512([]byte(input))), nil
						}

						return nil, nil
					},
				},
			},
			{
				Name: "TIMESTAMP",
				Implementation: sqlite.FunctionImpl{
					NArgs: 1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						if args[0] == nil {
							return nil, nil
						}
						input, okay := args[0].(string)
						if !okay {
							return nil, fmt.Errorf("TIMESTAMP: incorrect type (expected string; got %T)", args[0])
						}
						for _, timeFormat := range []string{TimeFormatMySQL, TimeFormatSQLite} {
							value, err := time.Parse(timeFormat, input)
							if err == nil {
								output := value.Format(TimeFormatSQLite)
								return output, nil
							}
						}
						return nil, fmt.Errorf("TIMESTAMP: could not parse input: %s", input)
					},
				},
			},
			{
				Name: "UNIX_TIMESTAMP",
				Implementation: sqlite.FunctionImpl{
					NArgs: -1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						if len(args) == 0 {
							output := time.Now().Unix()
							return output, nil
						}
						if len(args) != 1 {
							return nil, fmt.Errorf("UNIX_TIMESTAMP: incorrect parameter count: %d", len(args))
						}
						if args[0] == nil {
							return nil, nil
						}
						input, okay := args[0].(string)
						if !okay {
							return nil, fmt.Errorf("UNIX_TIMESTAMP: incorrect type (expected string; got %T)", args[0])
						}
						for _, timeFormat := range []string{TimeFormatMySQL, TimeFormatSQLite} {
							value, err := time.Parse(timeFormat, input)
							if err == nil {
								output := value.Unix()
								return output, nil
							}
						}
						return nil, fmt.Errorf("UNIX_TIMESTAMP: could not parse input: %s", input)
					},
				},
			},
			{
				Name: "UUID_TO_BIN",
				Implementation: sqlite.FunctionImpl{
					NArgs: 1,
					Scalar: func(ctx *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
						if args[0] == nil {
							return nil, nil
						}

						var input string
						switch v := args[0].(type) {
						case []byte:
							input = string(v)
						case string:
							input = v
						default:
							return nil, fmt.Errorf("UUID_TO_BIN: invalid parameter type: %T", v)
						}
						newUUID, err := uuid.Parse(input)
						if err != nil {
							return nil, fmt.Errorf("UUID_TO_BIN: could not parse UUID: %w", err)
						}
						contents, err := newUUID.MarshalBinary()
						if err != nil {
							return nil, fmt.Errorf("UUID_TO_BIN: could not marshal UUID: %w", err)
						}
						return contents, nil
					},
				},
			},
		}
		config.Functions = append(config.Functions, functions...)
	}
}

// pkcs7strip remove pkcs7 padding
// See: https://gist.github.com/nanmu42/b838acc10d393bc51cb861128ce7f89c
func pkcs7strip(data []byte, blockSize int) ([]byte, error) {
	length := len(data)
	if length == 0 {
		return nil, errors.New("pkcs7strip: Data is empty")
	}
	if length%blockSize != 0 {
		return nil, errors.New("pkcs7strip: Data is not block-aligned")
	}
	padLen := int(data[length-1])
	ref := bytes.Repeat([]byte{byte(padLen)}, padLen)
	if padLen > blockSize || padLen == 0 || !bytes.HasSuffix(data, ref) {
		return nil, errors.New("pkcs7strip: Invalid padding")
	}
	return data[:length-padLen], nil
}

// pkcs7pad add pkcs7 padding
// See: https://gist.github.com/nanmu42/b838acc10d393bc51cb861128ce7f89c
func pkcs7pad(data []byte, blockSize int) ([]byte, error) {
	if blockSize <= 1 || blockSize >= 256 {
		return nil, fmt.Errorf("pkcs7pad: Invalid block size %d", blockSize)
	} else {
		padLen := blockSize - len(data)%blockSize
		padding := bytes.Repeat([]byte{byte(padLen)}, padLen)
		return append(data, padding...), nil
	}
}
