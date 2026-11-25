package envoy

import (
	"net/netip"
	"strconv"

	"go.jacobcolvin.com/terrarium/config"
)

// Envoy bootstrap config types. These model the subset of the Envoy v3
// API used by terrarium's transparent SNI-filtering proxy.

// Bootstrap is the top-level Envoy bootstrap configuration.
type Bootstrap struct {
	LayeredRuntime      LayeredRuntime  `yaml:"layered_runtime"`
	OverloadManager     OverloadManager `yaml:"overload_manager"`
	BootstrapExtensions []NamedTyped    `yaml:"bootstrap_extensions,omitempty"`
	StaticResources     StaticResources `yaml:"static_resources"`
}

// LayeredRuntime holds the layers of the runtime configuration of
// Envoy. Create instances with [BuildLayeredRuntime].
type LayeredRuntime struct {
	Layers []RuntimeLayer `yaml:"layers"`
}

// RuntimeLayer is one layer of a [LayeredRuntime]. It sets the runtime
// values of StaticLayer when Envoy loads the bootstrap.
type RuntimeLayer struct {
	Name        string        `yaml:"name"`
	StaticLayer StaticRuntime `yaml:"static_layer"`
}

// StaticRuntime holds the runtime values that a bootstrap sets.
//
// RE2MaxProgramSizeErrorLevel is the largest RE2 program size of one
// regular expression. Envoy does not load a bootstrap that holds a
// regular expression with a larger program.
type StaticRuntime struct {
	RE2MaxProgramSizeErrorLevel int `yaml:"re2.max_program_size.error_level"`
}

// BuildLayeredRuntime returns the runtime configuration of a
// bootstrap. It raises the RE2 program size that Envoy accepts from
// the Envoy default of 100 to [config.MaxRegexProgramSize]. Validation
// allows that size for each pattern of an HTTP rule. A regular
// expression that the generator builds from a long wildcard domain
// also exceeds the Envoy default, and it fits in the raised limit.
func BuildLayeredRuntime() LayeredRuntime {
	return LayeredRuntime{
		Layers: []RuntimeLayer{{
			Name: "static",
			StaticLayer: StaticRuntime{
				RE2MaxProgramSizeErrorLevel: config.MaxRegexProgramSize,
			},
		}},
	}
}

// InternalListenerBootstrapExtension returns the bootstrap extension
// that enables Envoy's internal listener support. Required whenever a
// [Listener] is marked internal or a cluster endpoint uses an
// envoy_internal_address.
func InternalListenerBootstrapExtension() NamedTyped {
	return NamedTyped{
		Name: "envoy.bootstrap.internal_listener",
		TypedConfig: typeOnly{
			AtType: "type.googleapis.com/envoy.extensions.bootstrap.internal_listener.v3.InternalListener",
		},
	}
}

// OverloadManager configures Envoy's overload manager resource monitors.
type OverloadManager struct {
	ResourceMonitors []NamedTyped `yaml:"resource_monitors"`
}

// StaticResources holds the static listener and cluster definitions.
type StaticResources struct {
	Listeners []Listener `yaml:"listeners"`
	Clusters  []cluster  `yaml:"clusters"`
}

// Listener models an Envoy listener with filter chains and optional
// listener-level filters.
//
// EnableReusePort selects whether Envoy sets SO_REUSEPORT on the
// sockets of the listener. A nil value leaves the choice to Envoy,
// which sets the option on Linux. With the option, a second process
// that also sets it can bind the same address, and the kernel shares
// the incoming connections between the processes.
//
// AccessLog holds the access loggers of the listener itself. Envoy
// logs each connection of the listener to them when the connection
// closes. The access loggers of the filters of a chain log on their
// own.
//
// ListenerFiltersTimeout limits how long the listener filters of
// ListenerFilters wait for the client to send data, such as the
// ClientHello that the TLS inspector reads. An empty value leaves the
// default of Envoy, which is 15 seconds. When the time runs out, Envoy
// closes the connection without sending data to the client.
// ContinueOnListenerFiltersTimeout makes Envoy select a filter chain
// for the connection instead, with the data that the filters have read
// so far.
//
// FilterChainMatcher selects the chain of FilterChains for each
// connection by the name of the chain. A connection that the matcher
// gives no chain uses DefaultFilterChain. When FilterChainMatcher is
// set, each chain of FilterChains has a name that no other chain of
// the listener has, and no chain sets a filter_chain_match.
//
// Freebind sets IP_FREEBIND on the sockets of the listener, so Envoy
// binds an address of the listener that the host does not hold.
type Listener struct {
	DefaultFilterChain               *filterChain          `yaml:"default_filter_chain,omitempty"`
	FilterChainMatcher               *matcher              `yaml:"filter_chain_matcher,omitempty"`
	UDPListenerConfig                *udpListenerConfig    `yaml:"udp_listener_config,omitempty"`
	InternalListener                 *internalListenerOpts `yaml:"internal_listener,omitempty"`
	Address                          *address              `yaml:"address,omitempty"`
	EnableReusePort                  *bool                 `yaml:"enable_reuse_port,omitempty"`
	Name                             string                `yaml:"name"`
	ListenerFiltersTimeout           string                `yaml:"listener_filters_timeout,omitempty"`
	ListenerFilters                  []NamedTyped          `yaml:"listener_filters,omitempty"`
	FilterChains                     []filterChain         `yaml:"filter_chains,omitempty"`
	AccessLog                        []AccessLog           `yaml:"access_log,omitempty"`
	AdditionalAddresses              []additionalAddr      `yaml:"additional_addresses,omitempty"`
	Transparent                      bool                  `yaml:"transparent,omitempty"`
	Freebind                         bool                  `yaml:"freebind,omitempty"`
	ContinueOnListenerFiltersTimeout bool                  `yaml:"continue_on_listener_filters_timeout,omitempty"`
}

// internalListenerOpts marks a [Listener] as internal: it has no
// socket address and is reachable only from clusters whose endpoints
// use an envoy_internal_address naming it. Its presence is the signal;
// Envoy accepts an empty message.
type internalListenerOpts struct{}

// additionalAddr is an additional address for a [Listener]. Used to
// bind both IPv4 and IPv6 on a single logical listener. Required for
// TPROXY because the kernel's IPv4 socket lookup only finds AF_INET
// sockets, not dual-stack AF_INET6 sockets. A listener on loopback
// also needs it, because a socket on 127.0.0.1 does not accept the
// connections to [::1].
type additionalAddr struct {
	Address address `yaml:"address"`
}

type address struct {
	Pipe                 *pipeAddress          `yaml:"pipe,omitempty"`
	EnvoyInternalAddress *envoyInternalAddress `yaml:"envoy_internal_address,omitempty"`
	SocketAddress        socketAddress         `yaml:"socket_address,omitempty"`
}

// envoyInternalAddress models Envoy's EnvoyInternalAddress: a cluster
// endpoint address that targets an internal [Listener] by name instead
// of a network socket.
type envoyInternalAddress struct {
	ServerListenerName string `yaml:"server_listener_name"`
}

type socketAddress struct {
	Address    string `yaml:"address"`
	Protocol   string `yaml:"protocol,omitempty"`
	PortValue  int    `yaml:"port_value"`
	Ipv4Compat bool   `yaml:"ipv4_compat,omitempty"`
}

// NamedTyped is a generic Envoy config element with a name and typed_config.
type NamedTyped struct {
	TypedConfig any    `yaml:"typed_config"`
	Name        string `yaml:"name"`
}

// filterChain models an Envoy filter chain.
//
// FilterChainMatch limits the chain to the connections that it
// matches. A listener sets it only when it has no FilterChainMatcher,
// see [Listener].
type filterChain struct {
	TransportSocket  *transportSocket  `yaml:"transport_socket,omitempty"`
	FilterChainMatch *filterChainMatch `yaml:"filter_chain_match,omitempty"`
	Name             string            `yaml:"name,omitempty"`
	Filters          []filter          `yaml:"filters"`
}

// filterChainMatch models the part of Envoy's FilterChainMatch that
// selects a filter chain by the destination address of a connection
// or by its application protocol.
//
// Of the chains of a listener, Envoy selects the chain that holds the
// longest prefix of PrefixRanges that covers the address. After the
// original_dst listener filter, the destination address is the address
// that the client connected to, before a NAT rule sent the connection
// to the listener.
//
// A chain with ApplicationProtocols takes only a connection for which
// a listener filter detected one of those protocols. The listener
// filter of [httpInspectorListenerFilter] detects the protocols of
// plain HTTP.
type filterChainMatch struct {
	PrefixRanges         []cidrRange `yaml:"prefix_ranges,omitempty"`
	ApplicationProtocols []string    `yaml:"application_protocols,omitempty"`
}

// cidrRange models Envoy's CidrRange message, which holds one IPv4 or
// IPv6 prefix. The CidrRange message of the xDS API, which an
// [ipRangeMatcher] holds, has the same fields.
type cidrRange struct {
	AddressPrefix string `yaml:"address_prefix"`
	PrefixLen     int    `yaml:"prefix_len"`
}

type transportSocket struct {
	TypedConfig any    `yaml:"typed_config"`
	Name        string `yaml:"name"`
}

type downstreamTlsContext struct {
	AtType           string           `yaml:"@type"`
	CommonTlsContext commonTlsContext `yaml:"common_tls_context"`
}

type commonTlsContext struct {
	TlsCertificates []tlsCertificate `yaml:"tls_certificates"`
	AlpnProtocols   []string         `yaml:"alpn_protocols,omitempty"`
}

type tlsCertificate struct {
	CertificateChain dataSource `yaml:"certificate_chain"`
	PrivateKey       dataSource `yaml:"private_key"`
}

// dataSource models Envoy's DataSource message. A bootstrap sets one
// of the fields.
//
// EnvironmentVariable names a variable in the environment of the Envoy
// process. Envoy reads the variable when it loads the bootstrap, and
// it rejects the bootstrap when the variable is not set.
type dataSource struct {
	Filename            string `yaml:"filename,omitempty"`
	InlineString        string `yaml:"inline_string,omitempty"`
	EnvironmentVariable string `yaml:"environment_variable,omitempty"`
}

type upstreamTlsContext struct {
	CommonTlsContext *upstreamCommonTlsContext `yaml:"common_tls_context,omitempty"`
	AtType           string                    `yaml:"@type"`
}

type upstreamCommonTlsContext struct {
	ValidationContext *validationContext `yaml:"validation_context,omitempty"`
}

type validationContext struct {
	TrustedCA dataSource `yaml:"trusted_ca"`
}

// matcher models the xds.type.matcher.v3.Matcher message. It sets
// MatcherList or MatcherTree. OnNoMatch holds the result for an input
// that MatcherList or MatcherTree does not match. A nil OnNoMatch
// gives such an input no result.
type matcher struct {
	MatcherList *matcherList `yaml:"matcher_list,omitempty"`
	MatcherTree *matcherTree `yaml:"matcher_tree,omitempty"`
	OnNoMatch   *onMatch     `yaml:"on_no_match,omitempty"`
}

// matcherList models the MatcherList message of [matcher]. The result
// is the OnMatch of the first entry of Matchers whose predicate
// matches.
type matcherList struct {
	Matchers []fieldMatcher `yaml:"matchers"`
}

// fieldMatcher models one entry of a [matcherList].
type fieldMatcher struct {
	OnMatch   onMatch          `yaml:"on_match"`
	Predicate matcherPredicate `yaml:"predicate"`
}

// matcherPredicate models the Predicate message of a [fieldMatcher].
type matcherPredicate struct {
	SinglePredicate singlePredicate `yaml:"single_predicate"`
}

// singlePredicate matches the value that Input reads from a connection
// against ValueMatch. A connection without a value for Input does not
// match.
type singlePredicate struct {
	Input      typedExtensionConfig `yaml:"input"`
	ValueMatch xdsStringMatch       `yaml:"value_match"`
}

// xdsStringMatch models the xds.type.matcher.v3.StringMatcher message.
// It sets Exact or SafeRegex.
type xdsStringMatch struct {
	SafeRegex *xdsSafeRegex `yaml:"safe_regex,omitempty"`
	Exact     string        `yaml:"exact,omitempty"`
}

// xdsSafeRegex models the xds.type.matcher.v3.RegexMatcher message.
// Envoy rejects the message without the regular expression engine, so
// the google_re2 field is always present.
type xdsSafeRegex struct {
	GoogleRE2 struct{} `yaml:"google_re2"`
	Regex     string   `yaml:"regex"`
}

// matcherTree models the MatcherTree message of [matcher]. It sets
// ExactMatchMap or CustomMatch. With ExactMatchMap, the result is the
// entry whose key equals the value that Input reads from a connection.
// With CustomMatch, the matcher extension that it names computes the
// result from that value, see [ipMatcherConfig].
type matcherTree struct {
	ExactMatchMap *matchMap             `yaml:"exact_match_map,omitempty"`
	CustomMatch   *typedExtensionConfig `yaml:"custom_match,omitempty"`
	Input         typedExtensionConfig  `yaml:"input"`
}

// ipMatcherConfig models the xds.type.matcher.v3.IPMatcher message,
// which is the config of the IP range matcher extension. The matcher
// reads an IP address from its input. The result is the OnMatch of the
// entry of RangeMatchers that holds the longest prefix that covers the
// address.
type ipMatcherConfig struct {
	AtType        string           `yaml:"@type"`
	RangeMatchers []ipRangeMatcher `yaml:"range_matchers"`
}

// ipRangeMatcher models one entry of an [ipMatcherConfig].
//
// The OnMatch of an entry can hold a nested matcher that gives the
// connection no result. Envoy then tries the entry with the next
// shorter prefix that covers the address. It skips each such entry
// that sets Exclusive. So when every entry sets Exclusive, only the
// entry with the longest prefix gives a result.
type ipRangeMatcher struct {
	OnMatch   onMatch     `yaml:"on_match"`
	Ranges    []cidrRange `yaml:"ranges"`
	Exclusive bool        `yaml:"exclusive,omitempty"`
}

// matchMap models the MatchMap message of a [matcherTree].
type matchMap struct {
	Map map[string]onMatch `yaml:"map"`
}

// onMatch models the OnMatch message of [matcher]. It sets Matcher,
// which continues the match with a nested matcher, or Action, which
// ends the match with a result.
type onMatch struct {
	Matcher *matcher              `yaml:"matcher,omitempty"`
	Action  *typedExtensionConfig `yaml:"action,omitempty"`
}

// stringValue models the google.protobuf.StringValue message.
type stringValue struct {
	AtType string `yaml:"@type"`
	Value  string `yaml:"value"`
}

type filter struct {
	TypedConfig any    `yaml:"typed_config"`
	Name        string `yaml:"name"`
}

type typeOnly struct {
	AtType string `yaml:"@type"`
}

// DownstreamConnectionsConfig limits the number of active downstream connections.
type DownstreamConnectionsConfig struct {
	AtType                         string `yaml:"@type"`
	MaxActiveDownstreamConnections int    `yaml:"max_active_downstream_connections"`
}

type sniFilterConfig struct {
	DNSCacheConfig dnsCacheConfig `yaml:"dns_cache_config"`
	AtType         string         `yaml:"@type"`
	PortValue      int            `yaml:"port_value"`
}

type dnsCacheConfig struct {
	TypedDNSResolverConfig *typedExtensionConfig `yaml:"typed_dns_resolver_config,omitempty"`
	Name                   string                `yaml:"name"`
	DNSLookupFamily        string                `yaml:"dns_lookup_family"`
}

// typedExtensionConfig models an Envoy TypedExtensionConfig with a
// name and an arbitrary typed_config payload (e.g. [typeOnly] or
// [caresDNSResolverConfig]).
type typedExtensionConfig struct {
	TypedConfig any    `yaml:"typed_config"`
	Name        string `yaml:"name"`
}

// caresDNSResolverConfig models Envoy's CaresDnsResolverConfig for
// the c-ares DNS resolver. It specifies explicit resolver addresses
// and options to bypass system resolver configuration.
type caresDNSResolverConfig struct {
	AtType             string             `yaml:"@type"`
	Resolvers          []address          `yaml:"resolvers"`
	DNSResolverOptions dnsResolverOptions `yaml:"dns_resolver_options"`
}

// dnsResolverOptions models Envoy's DnsResolverOptions message.
type dnsResolverOptions struct {
	NoDefaultSearchDomain bool `yaml:"no_default_search_domain"`
}

type tcpProxyConfig struct {
	AtType     string      `yaml:"@type"`
	StatPrefix string      `yaml:"stat_prefix"`
	Cluster    string      `yaml:"cluster"`
	AccessLog  []AccessLog `yaml:"access_log,omitempty"`
}

// AccessLog models an Envoy access log configuration entry.
type AccessLog struct {
	TypedConfig any              `yaml:"typed_config"`
	Filter      *accessLogFilter `yaml:"filter,omitempty"`
	Name        string           `yaml:"name"`
}

// accessLogFilter models Envoy's AccessLogFilter message. An
// [AccessLog] writes only the requests that the filter matches. Envoy
// accepts one field of the filter.
type accessLogFilter struct {
	HeaderFilter    *accessLogHeaderFilter `yaml:"header_filter,omitempty"`
	AndFilter       *accessLogAndFilter    `yaml:"and_filter,omitempty"`
	ExtensionFilter *typedExtensionConfig  `yaml:"extension_filter,omitempty"`
}

// accessLogAndFilter models Envoy's AndFilter message, which matches
// the requests that every filter of Filters matches. Envoy requires at
// least two filters.
type accessLogAndFilter struct {
	Filters []accessLogFilter `yaml:"filters"`
}

// accessLogHeaderFilter models Envoy's HeaderFilter message, which
// matches a request by one of its headers.
type accessLogHeaderFilter struct {
	Header headerMatcher `yaml:"header"`
}

// celAccessLogFilterConfig models Envoy's ExpressionFilter message.
// It is the config of the access log filter that matches each request
// for which a Common Expression Language (CEL) expression is true.
type celAccessLogFilterConfig struct {
	AtType     string `yaml:"@type"`
	Expression string `yaml:"expression"`
}

// stderrAccessLogConfig models the StderrAccessLog typed config with
// an optional text format. When LogFormat is set, Envoy uses the provided
// format string instead of the default access log format.
type stderrAccessLogConfig struct {
	LogFormat *substitutionFormatString `yaml:"log_format,omitempty"`
	AtType    string                    `yaml:"@type"`
}

// httpGrpcAccessLogConfig models Envoy's HttpGrpcAccessLogConfig.
type httpGrpcAccessLogConfig struct {
	AtType       string                    `yaml:"@type"`
	CommonConfig commonGrpcAccessLogConfig `yaml:"common_config"`
}

// tcpGrpcAccessLogConfig models Envoy's TcpGrpcAccessLogConfig.
type tcpGrpcAccessLogConfig struct {
	AtType       string                    `yaml:"@type"`
	CommonConfig commonGrpcAccessLogConfig `yaml:"common_config"`
}

// commonGrpcAccessLogConfig is the shared config message both
// HttpGrpcAccessLog and TcpGrpcAccessLog reference.
//
// BufferFlushInterval encodes Envoy's google.protobuf.Duration as a
// duration string (e.g. "1s", "0.5s"). Envoy rejects integer
// milliseconds here.
type commonGrpcAccessLogConfig struct {
	LogName             string            `yaml:"log_name"`
	GrpcService         grpcServiceConfig `yaml:"grpc_service"`
	BufferFlushInterval string            `yaml:"buffer_flush_interval,omitempty"`
	CustomTags          []customTag       `yaml:"custom_tags,omitempty"`
	BufferSizeBytes     uint32            `yaml:"buffer_size_bytes,omitempty"`
}

// customTag models Envoy's tracing CustomTag message with a literal
// value. A gRPC access logger adds the tag to each entry that it
// sends.
type customTag struct {
	Literal customTagLiteral `yaml:"literal"`
	Tag     string           `yaml:"tag"`
}

// customTagLiteral models Envoy's CustomTag.Literal message.
type customTagLiteral struct {
	Value string `yaml:"value"`
}

// grpcServiceConfig models Envoy's core.GrpcService message. The
// envoy_grpc field references a cluster name; that cluster carries
// the access logs over the wire.
type grpcServiceConfig struct {
	EnvoyGrpc envoyGrpcConfig `yaml:"envoy_grpc"`
}

// envoyGrpcConfig is the cluster reference for a gRPC service.
type envoyGrpcConfig struct {
	ClusterName string `yaml:"cluster_name"`
}

// pipeAddress models Envoy's core.Pipe address: the path of a Unix
// domain socket. A cluster endpoint connects to the socket, and a
// listener binds it.
//
// Mode is the file mode that Envoy gives a socket that it binds. A
// zero value leaves the mode to the umask of the Envoy process.
type pipeAddress struct {
	Path string `yaml:"path"`
	Mode uint32 `yaml:"mode,omitempty"`
}

// explicitHTTPConfig wraps the HTTP/2 options used by the gRPC ALS
// cluster, since gRPC requires HTTP/2.
type explicitHTTPConfig struct {
	HTTP2Options *http2Options `yaml:"http2_protocol_options,omitempty"`
}

// http2Options is an empty placeholder. Its presence is the signal.
type http2Options struct{}

// substitutionFormatString models Envoy's SubstitutionFormatString
// with text_format_source and json_format fields for command-operator
// log formatting.
//
// With OmitEmptyValues, Envoy formats an operator without a result as
// the empty string. Without it, Envoy formats that operator as "-".
type substitutionFormatString struct {
	TextFormatSource *dataSource       `yaml:"text_format_source,omitempty"`
	JsonFormat       map[string]string `yaml:"json_format,omitempty"`
	OmitEmptyValues  bool              `yaml:"omit_empty_values,omitempty"`
}

// httpConnManagerConfig models the fields of Envoy's
// HttpConnectionManager that the listeners set.
//
// With StripTrailingHostDot, Envoy removes the trailing dot of the
// host from the authority of each request before it routes the request
// and before the HTTP filters run. The port stays, so "example.com.:443"
// becomes "example.com:443". The routes, the HTTP filters, the access
// loggers, and the upstream then see the host without the dot. DNS
// names are always fully qualified, so "example.com." and "example.com"
// are one name, and both match the rule for "example.com".
type httpConnManagerConfig struct {
	NormalizePath                *bool                 `yaml:"normalize_path,omitempty"`
	UseRemoteAddress             *bool                 `yaml:"use_remote_address,omitempty"`
	SkipXffAppend                *bool                 `yaml:"skip_xff_append,omitempty"`
	HTTPProtocolOptions          *http1ProtocolOptions `yaml:"http_protocol_options,omitempty"`
	AtType                       string                `yaml:"@type"`
	StatPrefix                   string                `yaml:"stat_prefix"`
	StreamIdleTimeout            string                `yaml:"stream_idle_timeout,omitempty"`
	PathWithEscapedSlashesAction string                `yaml:"path_with_escaped_slashes_action,omitempty"`
	RouteConfig                  routeConfig           `yaml:"route_config"`
	AccessLog                    []AccessLog           `yaml:"access_log,omitempty"`
	HTTPFilters                  []filter              `yaml:"http_filters"`
	UpgradeConfigs               []upgradeConfig       `yaml:"upgrade_configs,omitempty"`
	MergeSlashes                 bool                  `yaml:"merge_slashes,omitempty"`
	StripAnyHostPort             bool                  `yaml:"strip_any_host_port,omitempty"`
	StripTrailingHostDot         bool                  `yaml:"strip_trailing_host_dot,omitempty"`
}

// http1ProtocolOptions models the fields of Envoy's
// core.Http1ProtocolOptions that an HTTP connection manager sets for
// its HTTP/1 downstream connections.
//
// With AcceptHTTP10, Envoy serves HTTP/1.0 requests. Without it, Envoy
// answers each of them with status 426.
type http1ProtocolOptions struct {
	AcceptHTTP10 bool `yaml:"accept_http_10,omitempty"`
}

type upgradeConfig struct {
	UpgradeType string `yaml:"upgrade_type"`
}

type routeConfig struct {
	VirtualHosts []virtualHost `yaml:"virtual_hosts"`
}

// virtualHost models an Envoy virtual host.
//
// TypedPerFilterConfig holds, by the name of an HTTP filter, the
// config of that filter for the requests of the virtual host. It
// replaces the config that the connection manager holds for the
// filter.
type virtualHost struct {
	TypedPerFilterConfig map[string]any `yaml:"typed_per_filter_config,omitempty"`
	Name                 string         `yaml:"name"`
	Domains              []string       `yaml:"domains"`
	Routes               []route        `yaml:"routes"`
}

type route struct {
	Metadata               *metadata             `yaml:"metadata,omitempty"`
	Route                  *routeAction          `yaml:"route,omitempty"`
	DirectResponse         *directResponseAction `yaml:"direct_response,omitempty"`
	Match                  routeMatch            `yaml:"match"`
	RequestHeadersToAdd    []headerValueOption   `yaml:"request_headers_to_add,omitempty"`
	RequestHeadersToRemove []quotedString        `yaml:"request_headers_to_remove,omitempty"`
}

// routeMatch models Envoy's route.RouteMatch message.
//
// When SafeRegex is set (instead of Prefix), it acts as a path_specifier
// on the RouteMatch. Envoy evaluates this via CompiledGoogleReMatcher,
// which calls re2::RE2::FullMatch -- meaning the regex must match the
// entire request path, not a substring. For example, a regex of "/v1/"
// does NOT match the path "/v1/completions"; it only matches the
// literal three-character path "/v1/". To match paths that start with
// "/v1/", the regex must be "/v1/.*".
//
// This is the same full-string match behavior that Cilium produces,
// though the two systems arrive at it differently. Cilium applies
// path restrictions via a HeaderMatcher on the ":path" pseudo-header,
// evaluated by its custom "cilium.l7policy" Envoy filter through the
// NPDS (Network Policy Discovery Service) xDS API. Both mechanisms
// ultimately call CompiledGoogleReMatcher::match(), which delegates to
// RE2::FullMatch, so the behavioral outcome is identical.
//
// Audited and confirmed: terrarium's route-level safe_regex and
// Cilium's header-based L7 policy produce the same accept/reject
// decisions for any given path regex.
//
// Envoy source references:
//   - source/common/router/config_impl.cc: RouteEntryImplBase
//     applies safe_regex via CompiledGoogleReMatcher
//   - source/common/common/matchers.cc: CompiledGoogleReMatcher::match
//     calls re2::RE2::FullMatch
type routeMatch struct {
	SafeRegex      *safeRegex             `yaml:"safe_regex,omitempty"`
	Grpc           *grpcRouteMatchOptions `yaml:"grpc,omitempty"`
	ConnectMatcher *connectMatcher        `yaml:"connect_matcher,omitempty"`
	Prefix         string                 `yaml:"prefix,omitempty"`
	Path           string                 `yaml:"path,omitempty"`
	Headers        []headerMatcher        `yaml:"headers,omitempty"`
	FilterState    []filterStateMatcher   `yaml:"filter_state,omitempty"`
}

// filterStateMatcher models Envoy's FilterStateMatcher message. The
// matcher passes when the filter state of the request holds an object
// under Key and the text of that object passes StringMatch.
type filterStateMatcher struct {
	Key         string      `yaml:"key"`
	StringMatch stringMatch `yaml:"string_match"`
}

// connectMatcher is an empty message that, when present on a
// routeMatch, restricts the route to CONNECT requests. CONNECT has no
// path, so prefix and safe_regex path specifiers never match it; this
// is the only way to route CONNECT. Mirrors Envoy's
// route.RouteMatch.ConnectMatcher.
type connectMatcher struct{}

// grpcRouteMatchOptions is an empty message that, when present on a
// RouteMatch, restricts the route to gRPC requests (content-type
// application/grpc). Mirrors Envoy's route.RouteMatch.GrpcRouteMatchOptions.
type grpcRouteMatchOptions struct{}

// quotedString is a string that the bootstrap holds as a YAML
// double-quoted scalar. The YAML encoder writes most strings as plain
// scalars. The YAML parser of Envoy reads some plain scalars as YAML
// syntax, and Envoy then does not load the bootstrap. For example, the
// parser reads "?" as the key of a mapping. Envoy reads each
// double-quoted scalar as the string that the scalar holds.
//
// The parser also changes some strings without an error, and Envoy
// then enforces another string than the policy holds:
//
//   - It reads a NUL in a plain scalar as the start of an escape
//     sequence. It reads the regular expression /a.* from a plain
//     scalar that holds /a, a NUL, x2e, and *.
//   - It drops a tab at either end of a plain scalar.
//   - It does not keep a carriage return. The encoder writes a string
//     that holds a carriage return as a block scalar, where the
//     carriage return is a line break. The parser reads each line
//     break of a block scalar as a line feed.
//
// The bootstrap holds each header name and each header value of a
// policy in this type, because the policy can hold such a string. It
// also holds each regular expression of a [safeRegex] in this type.
type quotedString string

// MarshalYAML returns s as a YAML double-quoted scalar. Each escape
// sequence of [strconv.Quote] is also an escape sequence of a YAML
// double-quoted scalar. It means the same character there when s is
// valid UTF-8. Each string of a policy that [config.ParseConfig]
// returns is valid UTF-8, because the YAML decoder replaces each
// invalid byte with U+FFFD. [config.Config.Validate] also rejects
// each header name, each header value, each path, and each method
// that is not valid UTF-8.
func (s quotedString) MarshalYAML() ([]byte, error) {
	return []byte(strconv.Quote(string(s))), nil
}

// headerMatcher models Envoy's HeaderMatcher message.
//
// A matcher with StringMatch never matches a request that lacks the
// header, also when InvertMatch is set. With TreatMissingHeaderAsEmpty,
// the matcher handles such a request like a request with an empty
// header value.
//
// In Envoy 1.39 and later, a matcher with StringMatch compares each
// field of a header that the request repeats on its own. The matcher
// passes when one field passes. Envoy 1.38 and earlier compare the
// values of all fields, joined with commas.
type headerMatcher struct {
	StringMatch               *stringMatch `yaml:"string_match,omitempty"`
	PresentMatch              *bool        `yaml:"present_match,omitempty"`
	Name                      quotedString `yaml:"name"`
	InvertMatch               bool         `yaml:"invert_match,omitempty"`
	TreatMissingHeaderAsEmpty bool         `yaml:"treat_missing_header_as_empty,omitempty"`
}

type stringMatch struct {
	SafeRegex *safeRegex   `yaml:"safe_regex,omitempty"`
	Exact     quotedString `yaml:"exact,omitempty"`
}

// safeRegex models Envoy's RegexMatcher message. Envoy matches the
// whole input against Regex, as RE2::FullMatch does.
//
// The method, the path, and the host of an HTTP rule are regular
// expressions of the policy, and each can hold every character. Regex
// is therefore a [quotedString], so Envoy compiles the regular
// expression that the policy holds.
type safeRegex struct {
	Regex quotedString `yaml:"regex"`
}

type rbacConfig struct {
	Rules  rbacRules `yaml:"rules"`
	AtType string    `yaml:"@type"`
}

type rbacRules struct {
	Policies map[string]rbacPolicy `yaml:"policies"`
	Action   string                `yaml:"action"`
}

type rbacPolicy struct {
	Permissions []rbacPermission `yaml:"permissions"`
	Principals  []rbacPrincipal  `yaml:"principals"`
}

// rbacPermission represents a single RBAC permission check.
type rbacPermission struct {
	Header *headerMatcher `yaml:"header,omitempty"`
}

type rbacPrincipal struct {
	Any bool `yaml:"any"`
}

// headerValueOption models Envoy's HeaderValueOption message used
// by request_headers_to_add on routes. AppendAction controls whether
// the header value is appended or overwrites an existing value. Envoy
// adds a header with an empty value only when KeepEmptyValue is set.
type headerValueOption struct {
	Header         headerValue `yaml:"header"`
	AppendAction   string      `yaml:"append_action,omitempty"`
	KeepEmptyValue bool        `yaml:"keep_empty_value,omitempty"`
}

// headerValue models Envoy's HeaderValue message with a key/value pair.
type headerValue struct {
	Key   quotedString `yaml:"key"`
	Value quotedString `yaml:"value,omitempty"`
}

// metadata models Envoy's core.v3.Metadata message. FilterMetadata
// maps each namespace to the keys of that namespace and their values.
type metadata struct {
	FilterMetadata map[string]map[string]quotedString `yaml:"filter_metadata"`
}

// routeAction models the fields of Envoy's RouteAction that the routes
// set.
//
// HostRewrite is a substitution format string. When it is not empty,
// the router replaces the Host header of each request with the result
// of the format before it sends the request to the upstream. The
// router also stores the Host header that it replaced in the
// "x-envoy-original-host" header of the request. The route matchers
// and the other HTTP filters run before the router, so they see the
// Host header as it was. The cluster of the route selects its host
// after the router replaced the header.
type routeAction struct {
	MaxStreamDuration *maxStreamDuration   `yaml:"max_stream_duration,omitempty"`
	Cluster           string               `yaml:"cluster"`
	Timeout           string               `yaml:"timeout,omitempty"`
	HostRewrite       string               `yaml:"host_rewrite,omitempty"`
	UpgradeConfigs    []routeUpgradeConfig `yaml:"upgrade_configs,omitempty"`
}

// routeUpgradeConfig models the route-level
// RouteAction.UpgradeConfig. With UpgradeType CONNECT and a non-nil
// ConnectConfig, Envoy terminates the CONNECT request and streams its
// payload to the route's cluster as raw TCP, synthesizing the
// "200 Connection Established" response toward the client.
type routeUpgradeConfig struct {
	ConnectConfig *connectConfig `yaml:"connect_config,omitempty"`
	UpgradeType   string         `yaml:"upgrade_type"`
}

// connectConfig is an empty message enabling CONNECT termination on a
// [routeUpgradeConfig]. Its presence is the signal; Envoy accepts an
// empty message.
type connectConfig struct{}

// maxStreamDuration models Envoy's route.MaxStreamDuration message.
// GrpcTimeoutHeaderMax caps the duration extracted from the grpc-timeout
// request header. A value of "0s" means unlimited (honor the client value).
type maxStreamDuration struct {
	GrpcTimeoutHeaderMax string `yaml:"grpc_timeout_header_max"`
}

type directResponseAction struct {
	Body   *dataSource `yaml:"body,omitempty"`
	Status int         `yaml:"status"`
}

// httpDFPFilterConfig models the fields of the configuration of
// Envoy's dynamic forward proxy HTTP filter that the listeners set.
//
// The filter resolves the host of each request. It takes the port from
// the Host header and, when the header has no port, uses the default
// port of the cluster of the route. That default is 443 for a cluster
// with a TLS transport socket and 80 for every other cluster.
//
// With AllowDynamicHostFromFilterState, the filter reads the filter
// state of the request first. The value of the key
// "envoy.upstream.dynamic_host" replaces the host, and the value of the
// key "envoy.upstream.dynamic_port" replaces the port. The dynamic
// forward proxy cluster reads the port key with every configuration of
// the filter. A listener that stores the port key therefore sets this
// field. The filter then resolves the host for the port that the
// cluster connects to.
type httpDFPFilterConfig struct {
	AtType                          string         `yaml:"@type"`
	DNSCacheConfig                  dnsCacheConfig `yaml:"dns_cache_config"`
	AllowDynamicHostFromFilterState bool           `yaml:"allow_dynamic_host_from_filter_state,omitempty"`
}

// setFilterStateConfig models the configuration of Envoy's
// set_filter_state HTTP filter. The filter stores each value of
// OnRequestHeaders in the filter state of every request, in order,
// before the HTTP filters after it run.
//
// Envoy selects the route of a request before the HTTP filters run.
// With ClearRouteCache, the filter clears that route after it stored
// the values, and Envoy selects the route again when the next HTTP
// filter reads it. A filter whose values a route match reads must set
// ClearRouteCache.
type setFilterStateConfig struct {
	AtType           string             `yaml:"@type"`
	OnRequestHeaders []filterStateValue `yaml:"on_request_headers"`
	ClearRouteCache  bool               `yaml:"clear_route_cache,omitempty"`
}

// filterStateValue models Envoy's FilterStateValue message. Envoy
// stores the text of FormatString under ObjectKey. FactoryKey names
// the object factory that creates the object from the text. Without
// FactoryKey, ObjectKey must name a filter state key that Envoy has an
// object factory for, such as "envoy.upstream.dynamic_port".
//
// With SkipIfEmpty, Envoy stores no object when the text of
// FormatString is empty.
type filterStateValue struct {
	FormatString substitutionFormatString `yaml:"format_string"`
	ObjectKey    string                   `yaml:"object_key"`
	FactoryKey   string                   `yaml:"factory_key,omitempty"`
	SkipIfEmpty  bool                     `yaml:"skip_if_empty,omitempty"`
}

type cluster struct {
	ClusterType                   *clusterType     `yaml:"cluster_type,omitempty"`
	TransportSocket               *transportSocket `yaml:"transport_socket,omitempty"`
	LoadAssignment                *loadAssignment  `yaml:"load_assignment,omitempty"`
	TypedExtensionProtocolOptions map[string]any   `yaml:"typed_extension_protocol_options,omitempty"`
	Name                          string           `yaml:"name"`
	ConnectTimeout                string           `yaml:"connect_timeout"`
	Type                          string           `yaml:"type,omitempty"`
	LBPolicy                      string           `yaml:"lb_policy"`
	DNSLookupFamily               string           `yaml:"dns_lookup_family,omitempty"`
}

type clusterType struct {
	TypedConfig any    `yaml:"typed_config"`
	Name        string `yaml:"name"`
}

type clusterDFPConfig struct {
	AtType         string         `yaml:"@type"`
	DNSCacheConfig dnsCacheConfig `yaml:"dns_cache_config"`
}

type httpProtocolOptions struct {
	UpstreamHTTPProtocolOptions *upstreamHTTPProtocolOptions `yaml:"upstream_http_protocol_options,omitempty"`
	ExplicitHTTPConfig          *explicitHTTPConfig          `yaml:"explicit_http_config,omitempty"`
	AutoConfig                  *autoConfig                  `yaml:"auto_config,omitempty"`
	AtType                      string                       `yaml:"@type"`
}

// upstreamHTTPProtocolOptions models Envoy's UpstreamHttpProtocolOptions.
// The auto_sni option sets the upstream TLS SNI from the Host header;
// auto_san_validation validates the upstream cert SAN against the SNI.
type upstreamHTTPProtocolOptions struct {
	AutoSNI           bool `yaml:"auto_sni"`
	AutoSANValidation bool `yaml:"auto_san_validation"`
}

// autoConfig models Envoy's HttpProtocolOptions.AutoHttpConfig.
// An empty struct serializes to `auto_config: {}`, which tells Envoy
// to negotiate the upstream protocol via ALPN, falling back to HTTP/1.1
// when the upstream does not support h2.
type autoConfig struct{}

type loadAssignment struct {
	ClusterName string     `yaml:"cluster_name"`
	Endpoints   []endpoint `yaml:"endpoints"`
}

type endpoint struct {
	LBEndpoints []lbEndpoint `yaml:"lb_endpoints"`
}

type lbEndpoint struct {
	Endpoint endpointAddress `yaml:"endpoint"`
}

type endpointAddress struct {
	Address address `yaml:"address"`
}

// dnsCacheName is the shared dynamic-forward-proxy DNS cache name.
// The filter- and cluster-side references within one bootstrap must
// agree, so every [dnsCacheConfig] uses it.
const dnsCacheName = "dynamic_forward_proxy_cache"

// sharedDNSCacheConfig is the container-mode DNS cache: the loopback
// DNS proxy at 127.0.0.1:53 resolves every upstream name.
var sharedDNSCacheConfig = systemDNSCacheConfig([]netip.AddrPort{
	netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 53),
})

// systemDNSCacheConfig returns a dynamic-forward-proxy DNS cache
// configuration. With no explicit resolvers, Envoy uses the host's
// system resolver configuration (proxy mode's default). Explicit
// "ip:port" resolvers override it: container mode pins the loopback
// DNS proxy (see [sharedDNSCacheConfig]), and tests inject hermetic
// resolvers.
func systemDNSCacheConfig(resolvers []netip.AddrPort) dnsCacheConfig {
	cache := dnsCacheConfig{
		Name:            dnsCacheName,
		DNSLookupFamily: "ALL",
	}

	if len(resolvers) == 0 {
		return cache
	}

	addrs := make([]address, len(resolvers))
	for i, r := range resolvers {
		addrs[i] = address{SocketAddress: socketAddress{
			Address:   r.Addr().String(),
			PortValue: int(r.Port()),
		}}
	}

	cache.TypedDNSResolverConfig = &typedExtensionConfig{
		Name: "envoy.network.dns_resolver.cares",
		TypedConfig: caresDNSResolverConfig{
			AtType:    "type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig",
			Resolvers: addrs,
			DNSResolverOptions: dnsResolverOptions{
				NoDefaultSearchDomain: true,
			},
		},
	}

	return cache
}

// udpListenerConfig models Envoy's UdpListenerConfig message.
type udpListenerConfig struct {
	DownstreamSocketConfig downstreamSocketConfig `yaml:"downstream_socket_config"`
}

// downstreamSocketConfig models Envoy's UdpSocketConfig for GRO.
type downstreamSocketConfig struct {
	PreferGRO bool `yaml:"prefer_gro,omitempty"`
}

// udpProxyConfig models the Envoy UDP proxy filter typed config.
type udpProxyConfig struct {
	AtType                    string          `yaml:"@type"`
	StatPrefix                string          `yaml:"stat_prefix"`
	Matcher                   udpRouteMatcher `yaml:"matcher"`
	IdleTimeout               string          `yaml:"idle_timeout"`
	AccessLog                 []AccessLog     `yaml:"access_log,omitempty"`
	UsePerPacketLoadBalancing bool            `yaml:"use_per_packet_load_balancing,omitempty"`
}

// udpRouteMatcher models a minimal xds.type.matcher.v3.Matcher that
// routes all traffic to a single cluster via on_no_match.
type udpRouteMatcher struct {
	OnNoMatch udpRouteAction `yaml:"on_no_match"`
}

// udpRouteAction wraps a named typed action for the matcher on_no_match field.
type udpRouteAction struct {
	Action NamedTyped `yaml:"action"`
}

// udpRoute models envoy.extensions.filters.udp.udp_proxy.v3.Route.
type udpRoute struct {
	AtType  string `yaml:"@type"`
	Cluster string `yaml:"cluster"`
}

func boolPtr(v bool) *bool {
	return &v
}
