package filtering

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDNSFilter_ParentalLists exercises per-client settings, overlapping lists,
// exceptions, the protection switch, and reinitialization of the rule engines.
func TestDNSFilter_ParentalLists(t *testing.T) {
	d, _ := newForTest(t, &Config{
		ParentalControlChecker: newChecker("builtin-adult.test"),
	}, []Filter{
		{
			ID:   1,
			Data: []byte("||ads.test^\n||overlap.test^\n@@||allowed.test^"),
		},
		{
			ID:       2,
			Parental: true,
			Data: []byte("||adult.test^\n||overlap.test^\n||allowed.test^\n"+
				"||excepted.test^\n@@||excepted.test^\n0.0.0.0 hosts-adult.test"),
		},
	})
	t.Cleanup(d.Close)

	testCases := []struct {
		name       string
		host       string
		protection bool
		filtering  bool
		parental   bool
		want       Reason
	}{
		{"parental_on", "adult.test", true, true, true, FilteredParental},
		{"parental_off", "adult.test", true, true, false, NotFilteredNotFound},
		{"subdomain", "www.adult.test", true, true, true, FilteredParental},
		{"unrelated", "notadult.test", true, true, true, NotFilteredNotFound},
		{"ordinary_on", "ads.test", true, true, true, FilteredBlockList},
		{"ordinary_off", "ads.test", true, true, false, FilteredBlockList},
		{"overlap_on", "overlap.test", true, true, true, FilteredParental},
		{"overlap_off", "overlap.test", true, true, false, FilteredBlockList},
		{"ordinary_exception", "allowed.test", true, true, true, NotFilteredAllowList},
		{"parental_exception", "excepted.test", true, true, true, NotFilteredNotFound},
		{"filtering_off", "adult.test", true, false, true, FilteredParental},
		{"both_off", "adult.test", true, false, false, NotFilteredNotFound},
		{"protection_off", "adult.test", false, true, true, NotFilteredNotFound},
		{"hosts_rule", "hosts-adult.test", true, true, true, FilteredParental},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setts := &Settings{
				ProtectionEnabled: tc.protection,
				FilteringEnabled:  tc.filtering,
				ParentalEnabled:   tc.parental,
			}
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				res, err := d.CheckHost(tc.host, qtype, setts)
				require.NoError(t, err)
				assert.Equal(t, tc.want, res.Reason)
				assert.Equal(t, tc.want == FilteredParental || tc.want == FilteredBlockList, res.IsFiltered)
				if tc.want == FilteredParental {
					require.NotEmpty(t, res.Rules)
					assert.EqualValues(t, 2, res.Rules[0].FilterListID)
					assert.False(t, res.Rules[0].IP.IsValid())
				}
			}
		})
	}

	// Removing the local list must leave the built-in parental checker working.
	require.NoError(t, d.initFiltering(context.Background(), nil, nil))
	setts := &Settings{ProtectionEnabled: true, FilteringEnabled: true, ParentalEnabled: true}
	res, err := d.CheckHost("adult.test", dns.TypeA, setts)
	require.NoError(t, err)
	assert.Equal(t, NotFilteredNotFound, res.Reason)

	res, err = d.CheckHost("builtin-adult.test", dns.TypeA, setts)
	require.NoError(t, err)
	assert.Equal(t, FilteredParental, res.Reason)
}

// TestDNSFilter_ParentalListConfig verifies that moving a configured list into
// and out of the parental category rebuilds the active engines and that older
// API requests which omit the flag preserve the selected category.
func TestDNSFilter_ParentalListConfig(t *testing.T) {
	const listURL = "https://example.test/filter.txt"
	const host = "adult.test"

	dir := t.TempDir()
	flt := FilterYAML{
		Enabled: true,
		URL:     listURL,
		Name:    "Adult domains",
		Filter:  Filter{ID: 42},
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, filterDir), 0o750))
	require.NoError(t, os.WriteFile(flt.Path(dir), []byte("||adult.test^\n"), 0o600))

	d, _ := newForTest(t, &Config{
		DataDir:                dir,
		FilteringEnabled:       true,
		Filters:                []FilterYAML{flt},
		HTTPClient:             &http.Client{},
		MaxHTTPSize:            testFilterSize,
		ParentalControlChecker: newChecker("builtin-adult.test"),
	}, nil)
	t.Cleanup(d.Close)

	d.EnableFilters(false)
	setts := &Settings{ProtectionEnabled: true, FilteringEnabled: true}
	check := func(want Reason) {
		t.Helper()
		res, err := d.CheckHost(host, dns.TypeA, setts)
		require.NoError(t, err)
		assert.Equal(t, want, res.Reason)
	}

	check(FilteredBlockList)

	parental := true
	restart, err := d.filterSetProperties(listURL, flt, false, &parental)
	require.NoError(t, err)
	require.True(t, restart)
	d.EnableFilters(false)
	check(NotFilteredNotFound)
	setts.ParentalEnabled = true
	check(FilteredParental)

	// The persisted configuration and status API both expose the category.
	var filters, whitelist []FilterYAML
	var userRules []string
	d.writeFilterConfigs(&filters, &whitelist, &userRules)
	require.Len(t, filters, 1)
	assert.True(t, filters[0].Parental)
	assert.True(t, filterToJSON(filters[0]).Parental)

	// Older clients updating only the name or URL do not clear the flag.
	flt.Name = "Renamed domains"
	restart, err = d.filterSetProperties(listURL, flt, false, nil)
	require.NoError(t, err)
	assert.False(t, restart)
	check(FilteredParental)

	parental = false
	restart, err = d.filterSetProperties(listURL, flt, false, &parental)
	require.NoError(t, err)
	require.True(t, restart)
	d.EnableFilters(false)
	check(FilteredBlockList)
}
