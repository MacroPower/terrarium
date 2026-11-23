package config

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/token"
	"go.jacobcolvin.com/niceyaml"

	_ "embed"
)

//go:embed defaults.yaml
var defaultsYAML []byte

// DefaultConfig returns a config decoded from the embedded defaults.yaml.
func DefaultConfig() *Config {
	cfg, err := parseConfigRaw(context.Background(), defaultsYAML)
	if err != nil {
		panic(fmt.Sprintf("parsing embedded defaults.yaml: %v", err))
	}

	return cfg
}

// MarshalConfig returns the given config as YAML bytes.
//
// The document holds each string of cfg exactly when that string is
// valid UTF-8, so [ParseConfig] reads the same string from it.
// MarshalConfig therefore writes these strings as double-quoted
// scalars with escape sequences:
//
//   - Each string with a character that [strconv.IsPrint] rejects,
//     such as a tab, a carriage return, or a line feed.
//   - Each string that starts with "? ".
//   - Each YAML keyword for an infinity or for a value that is not a
//     number, such as ".inf" and ".nan".
//
// It writes every other string as the YAML encoder writes it, which
// is a plain scalar for most strings.
func MarshalConfig(cfg *Config) ([]byte, error) {
	node, err := yaml.ValueToNode(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshaling config: %w", err)
	}

	ast.Walk(scalarQuoter{}, node)

	// The YAML encoder also writes a node as its text and a line feed.
	return []byte(node.String() + "\n"), nil
}

// scalarQuoter is an [ast.Visitor] that gives a double-quoted token to
// each string node that [MarshalConfig] writes as a double-quoted
// scalar. A string node with that token writes its value as
// [strconv.Quote] does. Each escape sequence of [strconv.Quote] is
// also an escape sequence of a YAML double-quoted scalar. It means
// the same character there when the value is valid UTF-8.
//
// The YAML encoder quotes some strings itself, such as a string that
// starts with a space. The value of such a node is the quoted text,
// and its token is a string token. [needsEscapes] does not name that
// text, so scalarQuoter does not quote it a second time.
type scalarQuoter struct{}

// Visit implements [ast.Visitor].
func (q scalarQuoter) Visit(node ast.Node) ast.Visitor {
	s, ok := node.(*ast.StringNode)
	if !ok {
		return q
	}

	// The encoder gives a YAML keyword for a float, such as ".inf",
	// the token of that float. It writes the keyword as a plain
	// scalar, which the parser reads as a float. A string field then
	// holds the Go text of the float, such as "+Inf".
	if s.Token.Type != token.StringType || needsEscapes(s.Value) {
		s.Token = token.DoubleQuote(s.Value, strconv.Quote(s.Value), s.Token.Position)
	}

	return q
}

// needsEscapes reports whether s holds a character that
// [strconv.IsPrint] rejects, or starts with "? ". Besides the double
// quote and the backslash, [strconv.Quote] escapes exactly the
// characters that [strconv.IsPrint] rejects.
//
// The YAML encoder writes most such strings as a plain scalar or as
// a block scalar. The YAML parser then changes or rejects some of
// these strings:
//
//   - The parser removes each tab from a plain scalar.
//   - The parser reads a carriage return before a line feed in a
//     block scalar as part of the line break.
//   - For a string with a carriage return and without a line feed,
//     the encoder ends each line of the block scalar with a carriage
//     return. The parser rejects that document.
//   - The parser changes or rejects some block scalars whose lines
//     end with a line feed, such as the block scalar of "\n".
//   - The parser reads "? " at the start of a plain scalar as the
//     start of a mapping key, and it rejects the document.
//
// The YAML specification also requires an escape sequence for most
// control characters and for the byte order mark.
func needsEscapes(s string) bool {
	if strings.HasPrefix(s, "? ") {
		return true
	}

	return strings.ContainsFunc(s, func(r rune) bool {
		return !strconv.IsPrint(r)
	})
}

// MarshalDefaultConfig returns the default config as YAML bytes.
func MarshalDefaultConfig() ([]byte, error) {
	return MarshalConfig(DefaultConfig())
}

// parseConfigRaw parses a YAML terrarium config without validation.
func parseConfigRaw(ctx context.Context, data []byte) (*Config, error) {
	var cfg Config

	src := niceyaml.NewSourceFromBytes(data,
		niceyaml.WithDecodeOptions(yaml.DisallowUnknownField()),
	)
	dec, err := src.Decoder()
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	for _, doc := range dec.Documents() {
		err := doc.DecodeContext(ctx, &cfg)
		if err != nil {
			return nil, fmt.Errorf("parsing config: %w", err)
		}
	}

	return &cfg, nil
}

// ParseConfig parses and validates a YAML terrarium config.
func ParseConfig(ctx context.Context, data []byte) (*Config, error) {
	cfg, err := parseConfigRaw(ctx, data)
	if err != nil {
		return nil, err
	}

	err = cfg.Validate(ctx)
	if err != nil {
		return nil, err
	}

	return cfg, nil
}
