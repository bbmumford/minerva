/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package governance

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// nopTransport reaches no peer: a node wired to it signs its records and
// delivers them to its own subscribers, as every node does, and sends nothing.
type nopTransport struct{}

func (nopTransport) LocalID() swarm.NodeID                { return "" }
func (nopTransport) Send(swarm.NodeID, []byte) error      { return nil }
func (nopTransport) Broadcast([]byte) error               { return nil }
func (nopTransport) Peers() []swarm.NodeID                { return nil }
func (nopTransport) OnReceive(func(swarm.NodeID, []byte)) {}
func (nopTransport) OnPeerJoin(func(swarm.NodeID))        {}
func (nopTransport) OnPeerLeave(func(swarm.NodeID))       {}

// swarmNode returns a wired swarm node: its Broadcast delivers to this node's
// own subscribers on the caller's goroutine before it returns.
func swarmNode(t *testing.T) swarmtopic.Node {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n, err := swarm.New(swarm.Config{PrivKey: priv, TrustCheck: func(swarm.Record) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := swarm.Wire(n, nopTransport{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Stop() })
	sn, ok := n.(swarmtopic.Node)
	if !ok {
		t.Fatal("the swarm node does not broadcast")
	}
	return sn
}

// within runs fn and fails the test when it has not returned after d: a call
// that waits on a lock its own goroutine holds never returns.
func within(t *testing.T, d time.Duration, what string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(d):
		t.Fatalf("%s did not return within %s", what, d)
	}
}

func signedProposal(t *testing.T, id string) *ProtocolProposal {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &ProtocolProposal{ID: id, Title: "t", Description: "d", SpecCID: "bafy-spec", AuthorPubKey: pub,
		CreatedAt: time.Now(), VotingEnds: time.Now().Add(time.Hour)}
	SignProposal(p, priv)
	return p
}

func signedVote(t *testing.T, proposalID string) *ProposalVote {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := &ProposalVote{ProposalID: proposalID, VoterPubKey: pub, Vote: VoteFor}
	SignVote(v, priv)
	return v
}

// A valid proposal and a valid vote submitted on a node that delivers its own
// broadcast to this registry's subscriber are each stored once, and
// SubmitProposal and CastVote return.
func TestProposalAndVoteThroughASubscribedNodeReturn(t *testing.T) {
	g := NewGovernanceRegistry(swarmNode(t))
	defer g.Close()
	within(t, 2*time.Second, "SubmitProposal", func() error { return g.SubmitProposal(signedProposal(t, "p-1")) })
	within(t, 2*time.Second, "CastVote", func() error { return g.CastVote(signedVote(t, "p-1")) })
	if forCount, against, abstain := g.Tally("p-1"); forCount != 1 || against != 0 || abstain != 0 {
		t.Fatalf("Tally = %d/%d/%d, want one vote for", forCount, against, abstain)
	}
}

// A peer's proposal and vote are stored and not broadcast again.
func TestAPeersProposalAndVoteAreStoredAndNotBroadcastAgain(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	g := NewGovernanceRegistry(n)
	defer g.Close()
	for _, env := range []governanceEnvelope{{Proposal: signedProposal(t, "p-2")}, {Vote: signedVote(t, "p-2")}} {
		data, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		within(t, 2*time.Second, "delivery", func() error {
			n.Deliver(swarm.Record{Topic: governanceTopic, NodeID: "peer-1", Body: data, Broadcast: true})
			return nil
		})
	}
	if _, err := g.GetProposal("p-2"); err != nil {
		t.Fatalf("the peer's proposal was not stored: %v", err)
	}
	if forCount, _, _ := g.Tally("p-2"); forCount != 1 {
		t.Fatalf("Tally for = %d, want the peer's vote", forCount)
	}
	if sent := n.Sent(); len(sent) != 0 {
		t.Fatalf("the registry sent %+v for received governance messages, want nothing", sent)
	}
}

// After Close nothing reaches the registry, and a registry built again on the
// same node is the topic's only subscriber.
func TestCloseReleasesTheGovernanceSubscription(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	g := NewGovernanceRegistry(n)
	g.Close()
	data, err := json.Marshal(governanceEnvelope{Proposal: signedProposal(t, "p-3")})
	if err != nil {
		t.Fatal(err)
	}
	n.Deliver(swarm.Record{Topic: governanceTopic, NodeID: "peer-1", Body: data, Broadcast: true})
	if _, err := g.GetProposal("p-3"); err == nil {
		t.Fatal("a closed registry stored a proposal")
	}
	again := NewGovernanceRegistry(n)
	defer again.Close()
	if subs := n.Subscribers(governanceTopic); subs != 1 {
		t.Fatalf("the governance topic has %d subscribers after a rebuild, want 1", subs)
	}
}
