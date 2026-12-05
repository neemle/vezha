//! VEZHA-36 O6d QA and TL review: the adjacency rule of `config_lists` (F-1), attacked on the function itself.
//!
//! `config_lists` drops the config update that a `PolicyUpdate` directly follows: that is the end of a tick of the policy
//! loop (`policy.rs`: the config push, then the `PolicyUpdate`; the loop is the only sender of a `PolicyUpdate`). These
//! pure tests pin what the rule does with every order of the two messages that can come, so that a decision about it
//! is made on the facts: it is exact for every order the streaming tier can produce, and it has ONE blind spot (a
//! viewer's push between the tick's config and its `PolicyUpdate`: the tick's list stays and the viewer's goes), which
//! the current-thread runtime of the tests cannot reach, whatever the state of the agent's channel (see
//! `grpc_modes::viewer_join_o6d_qa_tests`); only a multi-thread runtime can part the two messages.

use super::*;

fn config(list: &[i32]) -> Received {
    Received::ConfigUpdate {
        active_collectors: list.to_vec(),
    }
}

fn command() -> Received {
    Received::Command {
        command_id: "c".to_string(),
        command_type: 1,
        params: Default::default(),
    }
}

const STANDING: [i32; 2] = [10, 3];
const WITH_VIEWER: [i32; 3] = [10, 1, 3];

#[test]
fn a_tick_alone_leaves_no_list() {
    let lists = config_lists(vec![config(&STANDING), Received::PolicyUpdate]);
    assert!(lists.is_empty(), "{lists:?}");
}

#[test]
fn a_ticks_pair_after_a_viewers_push_leaves_the_viewers_list() {
    let lists = config_lists(vec![
        config(&WITH_VIEWER),
        config(&STANDING),
        Received::PolicyUpdate,
    ]);
    assert_eq!(lists, vec![WITH_VIEWER.to_vec()]);
}

#[test]
fn a_viewers_push_after_a_ticks_pair_leaves_the_viewers_list() {
    let lists = config_lists(vec![
        config(&STANDING),
        Received::PolicyUpdate,
        config(&WITH_VIEWER),
    ]);
    assert_eq!(lists, vec![WITH_VIEWER.to_vec()]);
}

#[test]
fn a_tick_in_the_middle_of_a_run_of_pushes_costs_exactly_one_list() {
    let lists = config_lists(vec![
        config(&[10]),
        config(&STANDING),
        config(&STANDING),
        Received::PolicyUpdate,
        config(&WITH_VIEWER),
    ]);
    assert_eq!(
        lists,
        vec![vec![10], STANDING.to_vec(), WITH_VIEWER.to_vec()]
    );
}

#[test]
fn two_callers_that_push_the_same_list_stay_twice() {
    let lists = config_lists(vec![config(&WITH_VIEWER), config(&WITH_VIEWER)]);
    assert_eq!(lists, vec![WITH_VIEWER.to_vec(), WITH_VIEWER.to_vec()]);
}

#[test]
fn a_tick_that_sent_the_standing_list_twice_in_a_row_leaves_nothing() {
    let lists = config_lists(vec![
        config(&STANDING),
        Received::PolicyUpdate,
        config(&STANDING),
        Received::PolicyUpdate,
    ]);
    assert!(lists.is_empty(), "{lists:?}");
}

#[test]
fn another_message_between_the_config_and_the_policy_update_keeps_the_list() {
    let lists = config_lists(vec![
        config(&WITH_VIEWER),
        command(),
        Received::PolicyUpdate,
    ]);
    assert_eq!(lists, vec![WITH_VIEWER.to_vec()]);
}

#[test]
fn a_policy_update_without_a_config_before_it_drops_nothing_and_resets_the_rule() {
    let lists = config_lists(vec![
        Received::PolicyUpdate,
        config(&WITH_VIEWER),
        Received::PolicyUpdate,
        config(&STANDING),
    ]);
    // the second PolicyUpdate follows the viewer's list directly: the rule cannot tell it from a tick's pair
    assert_eq!(lists, vec![STANDING.to_vec()]);
}

#[test]
fn a_policy_update_after_a_policy_update_pops_once() {
    let lists = config_lists(vec![
        config(&WITH_VIEWER),
        config(&STANDING),
        Received::PolicyUpdate,
        Received::PolicyUpdate,
    ]);
    assert_eq!(lists, vec![WITH_VIEWER.to_vec()]);
}

/// The blind spot, as a fact: a viewer's push that lands between the tick's config and its `PolicyUpdate` is dropped in
/// the tick's place. The streaming tier cannot produce this order: nothing suspends between the two statements of the
/// tick when the channel has room, and when it is full both the tick and the viewer wait for the same lock, in the
/// order they came (`grpc_modes::viewer_join_o6d_qa_tests`); the runtime of the tests is a current-thread one.
#[test]
fn a_viewers_push_between_a_ticks_config_and_its_policy_update_is_dropped_in_the_ticks_place() {
    let lists = config_lists(vec![
        config(&STANDING),
        config(&WITH_VIEWER),
        Received::PolicyUpdate,
    ]);
    assert_eq!(
        lists,
        vec![STANDING.to_vec()],
        "the tick's list stays, the viewer's goes"
    );
}

/// For every interleaving of N viewer pushes with M complete ticks (a tick's two messages stay adjacent, as the policy
/// loop sends them), the lists the rule returns are exactly the viewers' pushes, in order.
#[test]
fn every_interleaving_of_whole_ticks_and_viewer_pushes_returns_the_viewers_pushes() {
    let viewers: Vec<Vec<i32>> = vec![vec![10, 1], vec![10, 1, 3], vec![10], vec![10, 3, 1]];
    let ticks = 3usize;
    // a position for every tick among the viewers' pushes (0..=len), in every order of ticks (they are equal)
    let slots = viewers.len() + 1;
    for code in 0..slots.pow(ticks as u32) {
        let mut at = Vec::new();
        let mut rest = code;
        for _ in 0..ticks {
            at.push(rest % slots);
            rest /= slots;
        }
        let mut received = Vec::new();
        for slot in 0..slots {
            for _ in at.iter().filter(|a| **a == slot) {
                received.push(config(&STANDING));
                received.push(Received::PolicyUpdate);
            }
            if slot < viewers.len() {
                received.push(config(&viewers[slot]));
            }
        }
        assert_eq!(config_lists(received.clone()), viewers, "{received:?}");
    }
}
