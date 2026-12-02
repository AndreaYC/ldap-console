package directory

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/AndreaYC/ldap-console/internal/ldapclient"
	"github.com/go-ldap/ldap/v3"
)

// MaxBulkNames caps the names one bulk lookup may resolve: each costs a
// GroupsOf walk, and all of them share one request timeout.
const MaxBulkNames = 200

const (
	bulkConcurrency = 4
	// nameChunk bounds how many names go into one OR filter.
	nameChunk = 20
	// nameChunkLimit bounds the entries one chunk's search may return.
	nameChunkLimit = 1000
)

// NameStatus says how one bulk input resolved.
type NameStatus string

const (
	NameFound     NameStatus = "found"
	NameNotFound  NameStatus = "notFound"
	NameAmbiguous NameStatus = "ambiguous"
	NameError     NameStatus = "error"
)

// PersonGroups is one input name, the account it resolved to and that
// account's groups. Matches holds the account when found, or every
// candidate when ambiguous; Groups is set only when found.
type PersonGroups struct {
	Query     string       `json:"query"`
	Status    NameStatus   `json:"status"`
	Matches   []Object     `json:"matches,omitempty"`
	MatchedBy string       `json:"matchedBy,omitempty"` // the attribute the name equals, e.g. proxyAddresses
	Groups    []Membership `json:"groups,omitempty"`
	Truncated bool         `json:"truncated,omitempty"`
	Error     string       `json:"error,omitempty"`
	NotFound  *NotFound    `json:"notFound,omitempty"`
}

// NotFound explains a name that matched no account: where it was looked
// for, accounts with a similar name, and other domains the directory
// pointed to instead of answering for them, where the account may be.
type NotFound struct {
	Searched    string   `json:"searched"`
	Suggestions []Object `json:"suggestions,omitempty"`
	Elsewhere   []string `json:"elsewhere,omitempty"`
}

// BulkResult answers GroupsOfMany, one row per input name in input order.
type BulkResult struct {
	People []PersonGroups `json:"people"`
}

// nameAttrs are compared exactly (case-insensitively) with each input name.
// On AD an email is also compared with proxyAddresses, where Exchange keeps
// every address a mailbox receives as "smtp:alias@domain" ("SMTP:" marks
// the primary one), so an alias finds its account too.
var nameAttrs = []string{"sAMAccountName", "userPrincipalName", "mail", "uid", "cn", "displayName"}

const (
	proxyAddresses = "proxyAddresses"
	// maxSuggestions is how many similar accounts a not-found name gets.
	maxSuggestions = 5
	// maxSuggestLookups bounds the extra searches one bulk lookup runs
	// for not-found names.
	maxSuggestLookups = 20
)

// suggestTimeout bounds one suggestion search: an unindexed substring
// search can be slow on a large directory. A variable for tests.
var suggestTimeout = 5 * time.Second

// accountFilter limits name matches to accounts: AD users and computers,
// inetOrgPerson and posixAccount entries. Groups are never people.
const accountFilter = "(|(objectClass=person)(objectClass=inetOrgPerson)(objectClass=posixAccount))"

// GroupsOfMany resolves each name to one account and returns its groups as
// GroupsOf does. A name is a full DN, DOMAIN\login, or an exact
// sAMAccountName, userPrincipalName, mail, uid, cn or displayName. Names
// that match nothing or several accounts are reported, not guessed. Errors
// are recorded per name, so one unreadable account does not hide the rest.
func (s *Service) GroupsOfMany(ctx context.Context, names []string) (BulkResult, error) {
	if len(names) > MaxBulkNames {
		return BulkResult{}, fmt.Errorf("at most %d names per lookup", MaxBulkNames)
	}
	matches, err := s.resolveNames(ctx, names)
	if err != nil {
		return BulkResult{}, err
	}
	out := BulkResult{People: make([]PersonGroups, len(names))}
	var missing []*PersonGroups // not found, in input order
	sem := make(chan struct{}, bulkConcurrency)
	var wg sync.WaitGroup
	for i, name := range names {
		p := &out.People[i]
		p.Query, p.Matches, p.Truncated, p.MatchedBy = name, matches[i].objects, matches[i].truncated, matches[i].matchedBy
		switch len(p.Matches) {
		case 0:
			p.Status = NameNotFound
			p.NotFound = &NotFound{Searched: s.base, Elsewhere: matches[i].referrals}
			missing = append(missing, p)
			continue
		case 1:
		default:
			p.Status = NameAmbiguous
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			res, err := s.GroupsOf(ctx, p.Matches[0].DN)
			if err != nil {
				p.Status, p.Error = NameError, err.Error()
				return
			}
			p.Status, p.Matches, p.Groups = NameFound, []Object{res.Subject}, res.Items
			p.Truncated = p.Truncated || res.Truncated
		}()
	}
	wg.Wait()

	// Suggestions are a courtesy: they run only once every found name has
	// its groups, so slow ones cannot use up the deadline those need, and
	// suggest bounds each one's time.
	for _, p := range missing[:min(len(missing), maxSuggestLookups)] {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			p.NotFound.Suggestions = s.suggest(ctx, p.Query)
		}()
	}
	wg.Wait()
	return out, nil
}

type nameMatches struct {
	objects   []Object
	matchedBy string // the attribute the name equals on the first match
	truncated bool
	referrals []string // other domains the directory pointed to while searching
}

// resolveNames returns the accounts matching each name, in input order.
func (s *Service) resolveNames(ctx context.Context, names []string) ([]nameMatches, error) {
	out := make([]nameMatches, len(names))
	var plain []int // indexes of names that are not DNs
	for i, name := range names {
		if !looksLikeDN(name) {
			plain = append(plain, i)
			continue
		}
		e, err := s.lookup(ctx, name)
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidDNSyntax) {
			continue // not a DN after all: reported as not found
		}
		if err != nil {
			return nil, err
		}
		if isAccount(e) { // a group's or OU's DN is not a person, as by name
			out[i].objects = []Object{toObject(e)}
		}
	}

	for chunk := range slices.Chunk(plain, nameChunk) {
		byKey := map[string][]int{} // lower-cased login -> indexes into names
		var f strings.Builder
		f.WriteString("(&" + accountFilter + "(|")
		for _, i := range chunk {
			key := loginKey(names[i])
			if _, dup := byKey[key]; !dup {
				v := ldap.EscapeFilter(key)
				for _, a := range nameAttrs {
					f.WriteString("(" + a + "=" + v + ")")
				}
				if s.isAD && strings.Contains(key, "@") {
					f.WriteString("(" + proxyAddresses + "=smtp:" + v + ")")
				}
			}
			byKey[key] = append(byKey[key], i)
		}
		f.WriteString("))")
		res, err := s.dir.Search(ctx, ldapclient.Query{
			Base: s.base, Scope: ldap.ScopeWholeSubtree, Filter: f.String(),
			Attrs: slices.Concat(objectAttrs, []string{"mail", "userPrincipalName", proxyAddresses}), Limit: nameChunkLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("resolve names: %w", err)
		}
		for _, e := range res.Entries {
			hit := nameValues(e)
			for key, idxs := range byKey {
				attr, ok := hit[key]
				if !ok {
					continue
				}
				o := toObject(e)
				for _, i := range idxs {
					if len(out[i].objects) == 0 {
						out[i].matchedBy = attr
					}
					out[i].objects = append(out[i].objects, o)
				}
			}
		}
		for _, i := range chunk {
			out[i].truncated = out[i].truncated || res.Truncated
			if len(out[i].objects) == 0 {
				out[i].referrals = res.Referrals
			}
		}
	}
	return out, nil
}

// isAccount applies accountFilter to an entry read by DN.
func isAccount(e *ldap.Entry) bool {
	for _, c := range e.GetAttributeValues("objectClass") {
		switch strings.ToLower(c) {
		case "person", "inetorgperson", "posixaccount":
			return true
		}
	}
	return false
}

// nameValues maps each lower-cased name an entry answers to onto the
// attribute holding it; proxyAddresses count only as smtp: addresses,
// without the prefix.
func nameValues(e *ldap.Entry) map[string]string {
	hit := map[string]string{}
	add := func(v, attr string) {
		if _, seen := hit[v]; !seen {
			hit[v] = attr
		}
	}
	for _, a := range nameAttrs {
		for _, v := range e.GetAttributeValues(a) {
			add(strings.ToLower(v), a)
		}
	}
	for _, v := range e.GetAttributeValues(proxyAddresses) {
		if typ, addr, ok := strings.Cut(v, ":"); ok && strings.EqualFold(typ, "smtp") {
			add(strings.ToLower(addr), proxyAddresses)
		}
	}
	return hit
}

// suggest finds accounts whose name contains the most telling part of a
// name that matched nothing exactly: "thomas.wiesend@example.eu" looks for
// "wiesend". It returns nil when there is no such part, or on any error:
// suggestions are a courtesy, never a reason to fail the lookup.
func (s *Service) suggest(ctx context.Context, name string) []Object {
	word := telling(name)
	if word == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, suggestTimeout)
	defer cancel()
	v := ldap.EscapeFilter(word)
	var f strings.Builder
	f.WriteString("(&" + accountFilter + "(|")
	for _, a := range nameAttrs {
		f.WriteString("(" + a + "=*" + v + "*)")
	}
	f.WriteString("))")
	res, err := s.dir.Search(ctx, ldapclient.Query{
		Base: s.base, Scope: ldap.ScopeWholeSubtree, Filter: f.String(), Attrs: objectAttrs, Limit: maxSuggestions,
	})
	if err != nil {
		return nil
	}
	out := make([]Object, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, toObject(e))
	}
	return out
}

// telling is the longest word of a name's login part, at least three
// letters: of an email only what comes before the @, since the domain is
// shared by everyone in it.
func telling(name string) string {
	key := loginKey(name)
	if local, _, ok := strings.Cut(key, "@"); ok {
		key = local
	}
	best := ""
	for _, w := range strings.FieldsFunc(key, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len([]rune(w)) > len([]rune(best)) {
			best = w
		}
	}
	if len([]rune(best)) < 3 {
		return ""
	}
	return best
}

// loginKey is the value compared with the naming attributes: DOMAIN\login
// becomes login, and case is folded as LDAP's matching rules fold it.
func loginKey(name string) string {
	name = strings.TrimSpace(name)
	if _, login, ok := strings.Cut(name, `\`); ok && !strings.Contains(name, "=") {
		name = login
	}
	return strings.ToLower(name)
}

// looksLikeDN accepts "CN=Alice,OU=Users,..." but not a display name that
// happens to contain "=" without parsing as a DN.
func looksLikeDN(name string) bool {
	if !strings.Contains(name, "=") {
		return false
	}
	dn, err := ldap.ParseDN(name)
	return err == nil && len(dn.RDNs) > 0
}
