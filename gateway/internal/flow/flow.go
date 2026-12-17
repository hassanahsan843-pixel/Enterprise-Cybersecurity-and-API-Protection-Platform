// Package flow limits what one caller may do over time with requests that are
// each valid: how much in total, with how many different targets, and in which
// order.
package flow

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/ratelimit"
)

type Kind string

const (
	Distinct Kind = "distinct" // at most Limit different values
	Total    Kind = "total"    // at most Limit in sum
	After    Kind = "after"    // only after another step, see Done
)

// Check is one rule applied to one request.
type Check struct {
	Key     string
	Kind    Kind
	Window  time.Duration
	Limit   float64
	Value   string
	Amount  float64
	Monitor bool
}

// Every rule of a request is looked at before anything is counted, so a refused
// request uses up nothing. Redis runs this alone, so replicas cannot both take
// the last place. A total is kept in 60 parts of the window, which makes it up
// to 1/60 stricter than exact.
var reserve = redis.NewScript(`
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local broken, stop, bad = {}, false, {}
for i, key in ipairs(KEYS) do
  local a = (i - 1) * 5
  local kind, window, limit, value = ARGV[a+1], tonumber(ARGV[a+2]), tonumber(ARGV[a+3]), ARGV[a+4]
  if kind == 'after' then
    bad[i] = redis.call('EXISTS', key) == 0
  else
    local all = redis.call('HGETALL', key)
    local n, known, sum, part = 0, false, 0, math.ceil(window / 60)
    for j = 1, #all, 2 do
      if kind == 'distinct' then
        if now - tonumber(all[j+1]) >= window then redis.call('HDEL', key, all[j])
        elseif all[j] == value then known = true
        else n = n + 1 end
      elseif (tonumber(all[j]) + 1) * part + window <= now then redis.call('HDEL', key, all[j])
      else sum = sum + tonumber(all[j+1]) end
    end
    if kind == 'distinct' then bad[i] = not known and n >= limit
    else bad[i] = sum + tonumber(value) > limit end
  end
  if bad[i] then
    broken[#broken+1] = i
    if ARGV[a+5] == '0' then stop = true end
  end
end
if not stop then
  for i, key in ipairs(KEYS) do
    local a = (i - 1) * 5
    local kind, window, value = ARGV[a+1], tonumber(ARGV[a+2]), ARGV[a+4]
    if kind ~= 'after' and not bad[i] then
      local part = math.ceil(window / 60)
      if kind == 'distinct' then redis.call('HSET', key, value, now)
      else redis.call('HINCRBYFLOAT', key, string.format('%.0f', math.floor(now / part)), value) end
      redis.call('PEXPIRE', key, window + part)
    end
  end
end
return broken`)

type Store struct {
	rdb     *redis.Client
	breaker ratelimit.Breaker
}

func NewStore(rdb *redis.Client) *Store { return &Store{rdb: rdb} }

// Reserve counts the request against all rules, or against none. It returns the
// positions of the rules it breaks.
func (s *Store) Reserve(ctx context.Context, checks []Check) ([]int, error) {
	return ratelimit.Ask(ctx, &s.breaker, func(ctx context.Context) ([]int, error) {
		var keys []string
		var args []any
		for _, c := range checks {
			value, monitor := c.Value, "0"
			if c.Kind == Total {
				value = strconv.FormatFloat(c.Amount, 'f', -1, 64)
			}
			if c.Monitor {
				monitor = "1"
			}
			keys = append(keys, c.Key)
			args = append(args, string(c.Kind), c.Window.Milliseconds(), c.Limit, value, monitor)
		}
		found, err := reserve.Run(ctx, s.rdb, keys, args...).Int64Slice()
		broken := make([]int, len(found))
		for i, n := range found {
			broken[i] = int(n) - 1
		}
		return broken, err
	})
}

// Done remembers that a step succeeded.
func (s *Store) Done(ctx context.Context, key string, within time.Duration) error {
	_, err := ratelimit.Ask(ctx, &s.breaker, func(ctx context.Context) (string, error) {
		return s.rdb.Set(ctx, key, "1", within).Result()
	})
	return err
}
