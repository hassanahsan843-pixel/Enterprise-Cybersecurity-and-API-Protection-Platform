package pipeline

import (
	"context"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// ShowDead lists messages in the dead letter topic. Contents are not printed,
// because they were not checked.
func ShowDead() error {
	client, err := Connect("admin")
	if err != nil {
		return err
	}
	defer client.Close()
	n, err := eachDead(client, Standard, func(r *kgo.Record) error {
		about := map[string]string{}
		for _, h := range r.Headers {
			about[h.Key] = string(h.Value)
		}
		fmt.Printf("%s  %-40s %q\n", r.Timestamp.UTC().Format(time.RFC3339), about["from"], about["reason"])
		return nil
	})
	fmt.Printf("%d message(s)\n", n)
	return err
}

// ReplayDead sends them through the pipeline again, for use after the cause was
// fixed. Those that still fail come back, and stored events are not repeated.
func ReplayDead() error {
	client, err := Connect("admin")
	if err != nil {
		return err
	}
	defer client.Close()
	n, err := replayDead(client, Standard)
	fmt.Printf("%d message(s) sent again\n", n)
	return err
}

func replayDead(client *kgo.Client, t Topics) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	remove := kadm.Offsets{}
	n, err := eachDead(client, t, func(r *kgo.Record) error {
		if err := client.ProduceSync(ctx, &kgo.Record{Topic: t.Raw, Key: r.Key, Value: r.Value}).FirstErr(); err != nil {
			return err
		}
		remove.AddOffset(r.Topic, r.Partition, r.Offset+1, -1)
		return nil
	})
	// Only what was sent is removed, also when the rest failed.
	if len(remove) > 0 {
		gone, failed := kadm.NewClient(client).DeleteRecords(ctx, remove)
		if failed == nil {
			failed = gone.Error()
		}
		if err == nil {
			err = failed
		}
	}
	return n, err
}

// eachDead visits what is in the topic now, not what arrives meanwhile.
func eachDead(client *kgo.Client, t Topics, visit func(*kgo.Record) error) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin := kadm.NewClient(client)
	starts, err := admin.ListStartOffsets(ctx, t.Dead)
	if err != nil {
		return 0, err
	}
	ends, err := admin.ListEndOffsets(ctx, t.Dead)
	if err != nil {
		return 0, err
	}
	from, left := map[int32]kgo.Offset{}, map[int32]int64{}
	ends.Each(func(end kadm.ListedOffset) {
		if start, ok := starts.Lookup(end.Topic, end.Partition); ok && start.Offset < end.Offset {
			from[end.Partition], left[end.Partition] = kgo.NewOffset().At(start.Offset), end.Offset
		}
	})
	client.AddConsumePartitions(map[string]map[int32]kgo.Offset{t.Dead: from})
	n := 0
	for len(left) > 0 {
		fetches := client.PollFetches(ctx)
		if err := fetches.Err(); err != nil {
			return n, err
		}
		for _, r := range fetches.Records() {
			end, open := left[r.Partition]
			if !open || r.Offset >= end {
				continue
			}
			if err := visit(r); err != nil {
				return n, err
			}
			n++
			if r.Offset == end-1 {
				delete(left, r.Partition)
			}
		}
	}
	return n, nil
}
