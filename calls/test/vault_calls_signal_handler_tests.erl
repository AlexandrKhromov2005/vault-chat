-module(vault_calls_signal_handler_tests).

-include_lib("eunit/include/eunit.hrl").

receipt_marks_verified_success_test() ->
    Active = {ok, #{active_calls => 0, active_calls_verified => true,
                    active_calls_drained => true, timed_out => false}},
    Events = {ok, event_stats(#{published => 4, published_during_drain => 4})},
    Receipt = vault_calls_signal_handler:receipt(Active, Events),
    ?assertEqual(1, maps:get(receipt_version, Receipt)),
    ?assertEqual(<<"calls_termination">>, maps:get(kind, Receipt)),
    ?assertEqual(<<"drained">>, maps:get(status, Receipt)),
    ?assertEqual(true, maps:get(drained, Receipt)),
    ?assertEqual(false, maps:get(timed_out, Receipt)),
    ?assertEqual(true, maps:get(active_calls_verified, Receipt)),
    ?assertEqual(true, maps:get(active_calls_drained, Receipt)),
    ?assertEqual(true, maps:get(events_available, Receipt)),
    ?assertEqual(true, maps:get(events_queue_drained, Receipt)),
    ?assertEqual(0, maps:get(events_queue_pending, Receipt)),
    ?assertEqual(4, maps:get(events_published_total, Receipt)),
    ?assertEqual(false, maps:get(producer_quiescence_verified, Receipt)).

receipt_records_timeout_and_incomplete_without_clean_status_test() ->
    ActiveTimeout = {error, timeout, #{active_calls => 1, active_calls_verified => true,
                                      active_calls_drained => false, timed_out => true}},
    EventsOk = {ok, event_stats(#{})},
    ActiveReceipt = vault_calls_signal_handler:receipt(ActiveTimeout, EventsOk),
    ?assertEqual(<<"timeout">>, maps:get(status, ActiveReceipt)),
    ?assertEqual(false, maps:get(drained, ActiveReceipt)),
    ?assertEqual(true, maps:get(timed_out, ActiveReceipt)),
    ?assertEqual(false, maps:get(active_calls_drained, ActiveReceipt)),

    ActiveOk = {ok, #{active_calls => 0, active_calls_verified => true,
                      active_calls_drained => true, timed_out => false}},
    EventsTimeout = {error, timeout, event_stats(#{queued => 1, publishing => true,
                                                   dropped => 1, dropped_during_drain => 1})},
    EventsReceipt = vault_calls_signal_handler:receipt(ActiveOk, EventsTimeout),
    ?assertEqual(<<"timeout">>, maps:get(status, EventsReceipt)),
    ?assertEqual(false, maps:get(drained, EventsReceipt)),
    ?assertEqual(true, maps:get(timed_out, EventsReceipt)),
    ?assertEqual(false, maps:get(events_queue_drained, EventsReceipt)),
    ?assertEqual(1, maps:get(events_queue_pending, EventsReceipt)),
    ?assertEqual(true, maps:get(events_in_flight, EventsReceipt)),
    ?assertEqual(1, maps:get(events_dropped_during_drain, EventsReceipt)),

    EventsFailed = {error, failed, event_stats(#{failed => 2, failed_during_drain => 1})},
    FailedReceipt = vault_calls_signal_handler:receipt(ActiveOk, EventsFailed),
    ?assertEqual(<<"failed">>, maps:get(status, FailedReceipt)),
    ?assertEqual(false, maps:get(drained, FailedReceipt)),
    ?assertEqual(false, maps:get(timed_out, FailedReceipt)),
    ?assertEqual(2, maps:get(events_failed_total, FailedReceipt)),

    EventsUnavailable = {error, unavailable, event_stats(#{available => false})},
    UnavailableReceipt = vault_calls_signal_handler:receipt(ActiveOk, EventsUnavailable),
    ?assertEqual(<<"unavailable">>, maps:get(status, UnavailableReceipt)),
    ?assertEqual(false, maps:get(events_available, UnavailableReceipt)),
    ?assertEqual(false, maps:get(drained, UnavailableReceipt)).

receipt_does_not_claim_clean_when_drain_changed_events_test() ->
    Active = {ok, #{active_calls => 0, active_calls_verified => true,
                    active_calls_drained => true, timed_out => false}},
    Events = {ok, event_stats(#{failed => 1, failed_during_drain => 1})},
    Receipt = vault_calls_signal_handler:receipt(Active, Events),
    ?assertEqual(<<"incomplete">>, maps:get(status, Receipt)),
    ?assertEqual(false, maps:get(drained, Receipt)),
    ?assertEqual(false, maps:get(events_queue_drained, Receipt)).

receipt_marks_component_proof_but_not_producer_quiescence_test() ->
    Active = {ok, #{active_calls => 0, active_calls_verified => true,
                    active_calls_drained => true, timed_out => false}},
    Events = {ok, event_stats(#{published => 4, published_during_drain => 4})},
    Receipt = vault_calls_signal_handler:receipt(Active, Events, producer_evidence(#{})),
    ?assertEqual(<<"drained">>, maps:get(status, Receipt)),
    ?assertEqual(true, maps:get(drained, Receipt)),
    ?assertEqual(true, maps:get(producer_components_verified, Receipt)),
    ?assertEqual(false, maps:get(producer_quiescence_verified, Receipt)),
    ?assertEqual(true, maps:get(admission_available, Receipt)),
    ?assertEqual(true, maps:get(admission_closed, Receipt)),
    ?assertEqual(0, maps:get(admission_in_flight, Receipt)),
    ?assertEqual(true, maps:get(admission_drained, Receipt)),
    ?assertEqual(true, maps:get(call_children_available, Receipt)),
    ?assertEqual(0, maps:get(call_children, Receipt)),
    ?assertEqual(true, maps:get(call_children_zero, Receipt)),
    ?assertEqual(true, maps:get(recovery_available, Receipt)),
    ?assertEqual(true, maps:get(recovery_ready, Receipt)),
    ?assertEqual(true, maps:get(recovery_verified, Receipt)).

receipt_fails_closed_for_missing_unknown_or_timed_out_components_test() ->
    Active = {ok, #{active_calls => 0, active_calls_verified => true,
                    active_calls_drained => true, timed_out => false}},
    Events = {ok, event_stats(#{})},
    Missing = vault_calls_signal_handler:receipt(Active, Events, #{}),
    ?assertEqual(false, maps:get(drained, Missing)),
    ?assertEqual(false, maps:get(producer_components_verified, Missing)),
    ?assertEqual(<<"unavailable">>, maps:get(status, Missing)),

    Invalid = vault_calls_signal_handler:receipt(Active, Events, unknown_evidence),
    ?assertEqual(false, maps:get(drained, Invalid)),
    ?assertEqual(false, maps:get(producer_components_verified, Invalid)),

    AdmissionTimeout = producer_evidence(#{
        admission => #{available => true, closed => true, in_flight => 1,
                       verified => false, timed_out => true},
        timed_out => true}),
    TimedOut = vault_calls_signal_handler:receipt(Active, Events, AdmissionTimeout),
    ?assertEqual(<<"timeout">>, maps:get(status, TimedOut)),
    ?assertEqual(true, maps:get(timed_out, TimedOut)),
    ?assertEqual(false, maps:get(drained, TimedOut)),
    ?assertEqual(1, maps:get(admission_in_flight, TimedOut)),
    ?assertEqual(false, maps:get(admission_drained, TimedOut)),

    LiveChildren = producer_evidence(#{
        call_children => #{available => true, count => 1,
                           verified => false, timed_out => false}}),
    Incomplete = vault_calls_signal_handler:receipt(Active, Events, LiveChildren),
    ?assertEqual(<<"incomplete">>, maps:get(status, Incomplete)),
    ?assertEqual(false, maps:get(drained, Incomplete)),
    ?assertEqual(1, maps:get(call_children, Incomplete)),
    ?assertEqual(false, maps:get(call_children_zero, Incomplete)),

    MissingRecovery = producer_evidence(#{
        recovery => #{available => false, ready => false,
                      verified => false, timed_out => false}}),
    Unavailable = vault_calls_signal_handler:receipt(Active, Events, MissingRecovery),
    ?assertEqual(<<"unavailable">>, maps:get(status, Unavailable)),
    ?assertEqual(false, maps:get(drained, Unavailable)),
    ?assertEqual(false, maps:get(recovery_available, Unavailable)),
    ?assertEqual(false, maps:get(recovery_ready, Unavailable)),
    ?assertEqual(false, maps:get(recovery_verified, Unavailable)),

    UnknownAdmission = producer_evidence(#{
        admission => #{available => true, closed => true, in_flight => 0}}),
    Unknown = vault_calls_signal_handler:receipt(Active, Events, UnknownAdmission),
    ?assertEqual(false, maps:get(drained, Unknown)),
    ?assertEqual(false, maps:get(admission_drained, Unknown)),
    ?assertEqual(false, maps:get(producer_components_verified, Unknown)),

    UnverifiedStore = vault_calls_signal_handler:receipt(
        {ok, #{active_calls => 0, active_calls_verified => false,
               active_calls_drained => true, timed_out => false}},
        Events, producer_evidence(#{})),
    ?assertEqual(false, maps:get(drained, UnverifiedStore)),
    ?assertEqual(false, maps:get(active_calls_verified, UnverifiedStore)).

receipt_fails_closed_for_restart_and_admission_loss_test() ->
    Active = {ok, #{active_calls => 0, active_calls_verified => true,
                    active_calls_drained => true, timed_out => false}},
    Restarted = {ok, event_stats(#{generation => 2, restarts => 1,
                                    restart_lost => 1, dropped => 1})},
    RestartReceipt = vault_calls_signal_handler:receipt(Active, Restarted),
    ?assertEqual(<<"incomplete">>, maps:get(status, RestartReceipt)),
    ?assertEqual(false, maps:get(drained, RestartReceipt)),
    ?assertEqual(false, maps:get(events_queue_drained, RestartReceipt)),
    ?assertEqual(2, maps:get(events_generation, RestartReceipt)),
    ?assertEqual(1, maps:get(events_restarts, RestartReceipt)),
    ?assertEqual(1, maps:get(events_restart_lost_total, RestartReceipt)),
    ?assertEqual(1, maps:get(events_dropped_total, RestartReceipt)),

    Rejected = {ok, event_stats(#{dropped => 2, admission_rejected => 2,
                                    dropped_during_drain => 2, frozen => true})},
    RejectedReceipt = vault_calls_signal_handler:receipt(Active, Rejected),
    ?assertEqual(<<"incomplete">>, maps:get(status, RejectedReceipt)),
    ?assertEqual(false, maps:get(drained, RejectedReceipt)),
    ?assertEqual(2, maps:get(events_dropped_total, RejectedReceipt)),
    ?assertEqual(2, maps:get(events_admission_rejected_total, RejectedReceipt)),
    ?assertEqual(true, maps:get(events_frozen, RejectedReceipt)).

receipt_requires_clean_sealed_generation_test() ->
    Active = {ok, #{active_calls => 0, active_calls_verified => true,
                    active_calls_drained => true, timed_out => false}},
    Producer = producer_evidence(#{seal_verified => true}),
    Clean = event_stats(#{generation => 1, restarts => 0, outstanding => 0, frozen => true}),
    Good = vault_calls_signal_handler:receipt(Active, {ok, Clean}, Producer),
    ?assertEqual(true, maps:get(producer_quiescence_verified, Good)),
    lists:foreach(fun(Override) ->
        Bad = vault_calls_signal_handler:receipt(Active, {ok, maps:merge(Clean, Override)}, Producer),
        ?assertEqual(false, maps:get(producer_quiescence_verified, Bad))
    end, [#{generation => 2}, #{restarts => 1}, #{frozen => false}, #{outstanding => 1}, #{admission_timeout => 1}]).

producer_evidence(Overrides) ->
    Base = #{
        admission => #{available => true, closed => true, in_flight => 0,
                       verified => true, timed_out => false},
        call_children => #{available => true, count => 0,
                           verified => true, timed_out => false},
        recovery => #{available => true, ready => true,
                      verified => true, timed_out => false},
        timed_out => false},
    maps:merge(Base, Overrides).

event_stats(Overrides) ->
    maps:merge(#{available => true, published => 0, failed => 0, dropped => 0,
                 queued => 0, publishing => false, published_during_drain => 0,
                 failed_during_drain => 0, dropped_during_drain => 0}, Overrides).
