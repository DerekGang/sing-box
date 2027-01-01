package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

type fakeConfiguredDNSTransport struct {
	*fakeDNSTransport
	serverAddresses []netip.Addr
	searchDomains   []string
}

func (t *fakeConfiguredDNSTransport) PreferredDomain(domain string) bool {
	return true
}

func (t *fakeConfiguredDNSTransport) ServerAddresses() []netip.Addr {
	return t.serverAddresses
}

func (t *fakeConfiguredDNSTransport) SearchDomains() []string {
	return t.searchDomains
}

func newValidationTestRouter(transports ...adapter.DNSTransport) *Router {
	transportMap := make(map[string]adapter.DNSTransport)
	for _, transport := range transports {
		transportMap[transport.Tag()] = transport
	}
	return &Router{
		ctx:    context.Background(),
		logger: log.NewNOPFactory().Logger(),
		transport: &fakeDNSTransportManager{
			transports:       transportMap,
			defaultTransport: transportMap["local"],
		},
		client: NewClient(ClientOptions{
			Context:      context.Background(),
			DisableCache: true,
			Logger:       log.NewNOPFactory().Logger(),
		}),
	}
}

func TestRouterInitializeValidatesRuleItemServers(t *testing.T) {
	t.Parallel()

	routeAction := option.DNSRuleAction{
		Action:       C.RuleActionTypeRoute,
		RouteOptions: option.DNSRouteActionOptions{Server: "local"},
	}
	defaultRule := func(rule option.RawDefaultDNSRule) option.DNSRule {
		return option.DNSRule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: rule,
				DNSRuleAction:     routeAction,
			},
		}
	}
	nestedRule := func(rule option.RawDefaultDNSRule) option.DNSRule {
		return option.DNSRule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: rule,
			},
		}
	}
	newRouter := func() *Router {
		return newValidationTestRouter(
			&fakeDNSTransport{tag: "local"},
			&fakeConfiguredDNSTransport{
				fakeDNSTransport: &fakeDNSTransport{tag: "hosts"},
				serverAddresses:  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
				searchDomains:    []string{"example.com"},
			},
		)
	}

	t.Run("missing preferred_by server", func(t *testing.T) {
		t.Parallel()
		router := newRouter()
		err := router.Initialize([]option.DNSRule{
			defaultRule(option.RawDefaultDNSRule{
				PreferredBy: badoption.Listable[string]{"nosuchserver"},
			}),
		})
		require.ErrorContains(t, err, "dns rule[0]: DNS server not found: nosuchserver")
	})

	t.Run("preferred_by server without support", func(t *testing.T) {
		t.Parallel()
		router := newRouter()
		err := router.Initialize([]option.DNSRule{
			defaultRule(option.RawDefaultDNSRule{
				PreferredBy: badoption.Listable[string]{"local"},
			}),
		})
		require.ErrorContains(t, err, "dns rule[0]: DNS server type does not support preferred_by: fake")
	})

	t.Run("nested logical rule preferred_by server", func(t *testing.T) {
		t.Parallel()
		router := newRouter()
		err := router.Initialize([]option.DNSRule{{
			Type: C.RuleTypeLogical,
			LogicalOptions: option.LogicalDNSRule{
				RawLogicalDNSRule: option.RawLogicalDNSRule{
					Mode: C.LogicalTypeAnd,
					Rules: []option.DNSRule{
						nestedRule(option.RawDefaultDNSRule{
							PreferredBy: badoption.Listable[string]{"nosuchserver"},
						}),
					},
				},
				DNSRuleAction: routeAction,
			},
		}})
		require.ErrorContains(t, err, "dns rule[0]: sub rule[0]: DNS server not found: nosuchserver")
	})

	t.Run("missing dns_server_address server", func(t *testing.T) {
		t.Parallel()
		router := newRouter()
		serverAddresses := &badjson.TypedMap[string, badoption.Listable[*badoption.Prefixable]]{}
		serverAddresses.Put("nosuchserver", nil)
		err := router.Initialize([]option.DNSRule{
			defaultRule(option.RawDefaultDNSRule{
				DNSServerAddress: serverAddresses,
			}),
		})
		require.ErrorContains(t, err, "dns rule[0]: DNS server not found: nosuchserver")
	})

	t.Run("missing dns_search_domain server", func(t *testing.T) {
		t.Parallel()
		router := newRouter()
		searchDomains := &badjson.TypedMap[string, badoption.Listable[string]]{}
		searchDomains.Put("nosuchserver", nil)
		err := router.Initialize([]option.DNSRule{
			defaultRule(option.RawDefaultDNSRule{
				DNSSearchDomain: searchDomains,
			}),
		})
		require.ErrorContains(t, err, "dns rule[0]: DNS server not found: nosuchserver")
	})

	t.Run("supported server tags", func(t *testing.T) {
		t.Parallel()
		router := newRouter()
		serverAddresses := &badjson.TypedMap[string, badoption.Listable[*badoption.Prefixable]]{}
		serverAddresses.Put("hosts", nil)
		searchDomains := &badjson.TypedMap[string, badoption.Listable[string]]{}
		searchDomains.Put("hosts", nil)
		err := router.Initialize([]option.DNSRule{
			defaultRule(option.RawDefaultDNSRule{
				PreferredBy:      badoption.Listable[string]{"hosts"},
				DNSServerAddress: serverAddresses,
				DNSSearchDomain:  searchDomains,
			}),
		})
		require.NoError(t, err)
	})
}
