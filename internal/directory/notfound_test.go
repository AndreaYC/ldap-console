package directory

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AndreaYC/ldap-console/internal/ldapclient"
	"github.com/AndreaYC/ldap-console/internal/ldaptest"
)

const wiesendDN = "CN=Thomas Wiesend,OU=Users," + ldaptest.BaseDN

// withMailbox adds an Exchange-style account whose .eu address exists only
// as a proxyAddresses alias.
func withMailbox() ldaptest.Config {
	cfg := ldaptest.CorpAD()
	cfg.Entries = append(cfg.Entries, ldaptest.NewEntry(wiesendDN,
		"objectClass", "top", "objectClass", "person", "objectClass", "user",
		"cn", "Thomas Wiesend", "displayName", "Wiesend, Thomas", "sAMAccountName", "twiesend",
		"mail", "Thomas.Wiesend@example.de", "userPrincipalName", "twiesend@corp.local",
		"proxyAddresses", "SMTP:Thomas.Wiesend@example.de",
		"proxyAddresses", "smtp:Thomas.Wiesend@example.eu",
		"proxyAddresses", "X500:/o=Org/ou=Exchange/cn=Recipients/cn=thomas.wiesend@example.at"))
	return cfg
}

// spySearcher records filters and adds referrals to every search result,
// as AD does when part of the tree lives in another domain.
type spySearcher struct {
	Searcher
	refs    []string
	mu      sync.Mutex
	filters []string
}

func (s *spySearcher) Search(ctx context.Context, q ldapclient.Query) (ldapclient.Result, error) {
	s.mu.Lock()
	s.filters = append(s.filters, q.Filter)
	s.mu.Unlock()
	res, err := s.Searcher.Search(ctx, q)
	if err == nil {
		res.Referrals = s.refs
	}
	return res, err
}

func spyService(t *testing.T, cfg ldaptest.Config, isAD bool, refs ...string) (*Service, *spySearcher) {
	t.Helper()
	srv := ldaptest.Start(t, cfg)
	c, err := ldapclient.New(context.Background(), ldapclient.Config{URL: srv.URL, BindDN: cfg.BindDN, Password: cfg.Password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	spy := &spySearcher{Searcher: c, refs: refs}
	return New(spy, ldaptest.BaseDN, isAD), spy
}

func TestGroupsOfManyFindsAnEmailAliasInProxyAddresses(t *testing.T) {
	res, err := newService(t, withMailbox(), ldaptest.BaseDN, true).GroupsOfMany(context.Background(),
		[]string{"Thomas.Wiesend@example.eu", "thomas.wiesend@example.de", "thomas.wiesend@example.at"})
	if err != nil {
		t.Fatal(err)
	}
	if p := res.People[0]; p.Status != NameFound || p.Matches[0].DN != wiesendDN || p.MatchedBy != proxyAddresses {
		t.Errorf("alias: %s %+v matchedBy=%q", p.Status, p.Matches, p.MatchedBy)
	}
	if p := res.People[1]; p.Status != NameFound || p.MatchedBy != "mail" {
		t.Errorf("primary address: %s matchedBy=%q, want mail", p.Status, p.MatchedBy)
	}
	if p := res.People[2]; p.Status != NameNotFound {
		t.Errorf("an X500 address is not an email: %s %+v", p.Status, p.Matches)
	}
}

func TestNotFoundNamesSaySearchedBaseAndSuggestSimilarAccounts(t *testing.T) {
	res, err := newService(t, withMailbox(), ldaptest.BaseDN, true).GroupsOfMany(context.Background(),
		[]string{"thomas.wiesen@example.eu", "zz", "nobody-at-all"})
	if err != nil {
		t.Fatal(err)
	}
	typo := res.People[0]
	if typo.Status != NameNotFound || typo.NotFound == nil || typo.NotFound.Searched != ldaptest.BaseDN {
		t.Fatalf("typo row = %+v", typo)
	}
	if len(typo.NotFound.Suggestions) != 1 || typo.NotFound.Suggestions[0].DN != wiesendDN {
		t.Errorf("suggestions = %+v, want Thomas Wiesend", typo.NotFound.Suggestions)
	}
	if s := res.People[1].NotFound; s == nil || s.Suggestions != nil {
		t.Errorf("a name too short to search for gets no suggestions: %+v", s)
	}
	if s := res.People[2].NotFound; s == nil || len(s.Suggestions) != 0 {
		t.Errorf("nobody-at-all: %+v", s)
	}
	if res.People[0].Groups != nil || res.People[0].Matches != nil {
		t.Error("a suggestion is not a match")
	}
}

func TestNotFoundNamesReportOtherDomainsTheDirectoryPointedTo(t *testing.T) {
	ref := "ldap://eu.corp.local/DC=eu,DC=corp,DC=local"
	s, _ := spyService(t, withMailbox(), true, ref)
	res, err := s.GroupsOfMany(context.Background(), []string{"someone@example.eu", "carol"})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.People[0].NotFound; got == nil || !slices.Equal(got.Elsewhere, []string{ref}) {
		t.Errorf("not found row = %+v, want elsewhere %s", got, ref)
	}
	if res.People[1].Status != NameFound || res.People[1].NotFound != nil {
		t.Errorf("a found name carries no not-found help: %+v", res.People[1])
	}
	ex, err := s.Explain(context.Background(), "someone@example.eu", "(objectClass=*)", "")
	if err != nil || ex.NotFound == nil || !slices.Equal(ex.NotFound.Elsewhere, []string{ref}) || ex.NotFound.Searched != ldaptest.BaseDN {
		t.Errorf("explain not found = %+v, %v", ex.NotFound, err)
	}
}

func TestProxyAddressesAreAskedForOnlyOnADAndOnlyForEmails(t *testing.T) {
	ad, spy := spyService(t, withMailbox(), true)
	if _, err := ad.GroupsOfMany(context.Background(), []string{"x@example.eu"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(spy.filters[0], "(proxyAddresses=smtp:x@example.eu)") {
		t.Errorf("AD email filter = %s", spy.filters[0])
	}
	if _, err := ad.GroupsOfMany(context.Background(), []string{"plainlogin"}); err != nil {
		t.Fatal(err)
	}
	if f := spy.filters[len(spy.filters)-2]; strings.Contains(f, "proxyAddresses") {
		t.Errorf("a login name needs no proxyAddresses test: %s", f)
	}
	other, spy2 := spyService(t, withMailbox(), false)
	if _, err := other.GroupsOfMany(context.Background(), []string{"x@example.eu"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(spy2.filters[0], "proxyAddresses") {
		t.Errorf("non-AD filter = %s", spy2.filters[0])
	}
}

func TestTellingPicksTheLongestWordOfTheLoginPart(t *testing.T) {
	for in, want := range map[string]string{
		"thomas.wiesend@example.eu": "wiesend",
		`CORP\anna-lena`:            "anna",
		"Jürgen Müller":             "jürgen",
		"ab@verylongdomain.example": "",
		"x":                         "",
	} {
		if got := telling(in); got != want {
			t.Errorf("telling(%q) = %q, want %q", in, got, want)
		}
	}
}

// slowSuggestions stalls every substring search, as an unindexed one can on
// a large directory, until its context ends.
type slowSuggestions struct{ Searcher }

func (s slowSuggestions) Search(ctx context.Context, q ldapclient.Query) (ldapclient.Result, error) {
	if strings.Contains(q.Filter, "=*") && !strings.Contains(q.Filter, "objectClass=*") {
		<-ctx.Done()
		return ldapclient.Result{}, ctx.Err()
	}
	return s.Searcher.Search(ctx, q)
}

func TestSlowSuggestionsDoNotCostFoundNamesTheirGroups(t *testing.T) {
	defer func(d time.Duration) { suggestTimeout = d }(suggestTimeout)
	suggestTimeout = 50 * time.Millisecond
	srv := ldaptest.Start(t, withMailbox())
	c, err := ldapclient.New(context.Background(), ldapclient.Config{URL: srv.URL, BindDN: withMailbox().BindDN, Password: withMailbox().Password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := New(slowSuggestions{c}, ldaptest.BaseDN, true)

	// Not-found names come first, so suggesting inline would stall the
	// found name's group walk past the request's deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	res, err := s.GroupsOfMany(ctx, []string{"nobody-one", "nobody-two", "nobody-three", "carol"})
	if err != nil {
		t.Fatal(err)
	}
	if p := res.People[3]; p.Status != NameFound || p.Error != "" {
		t.Errorf("carol = %s %q, want found", p.Status, p.Error)
	}
	for _, p := range res.People[:3] {
		if p.Status != NameNotFound || p.NotFound == nil || p.NotFound.Suggestions != nil {
			t.Errorf("%s = %s %+v", p.Query, p.Status, p.NotFound)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v: each suggestion should give up after %v", d, suggestTimeout)
	}
}
