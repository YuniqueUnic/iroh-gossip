use super::*;

#[test]
fn broadcast_budget_fits_the_actual_frame_at_every_forwarding_round() {
    let encoded_size = |len, scope| {
        let frame = crate::proto::topic::Message::<[u8; 32]>::Gossip(Message::Gossip(Gossip {
            id: MessageId([0; 32]),
            content: Bytes::from(vec![0; len]),
            scope,
        }));
        postcard::experimental::serialized_size(&frame).unwrap()
    };
    // Include the byte-length prefix transition at 16 KiB, independently of
    // the frame limit. Forwarding has its own round-prefix transitions.
    for limit in [512, 4096].into_iter().chain(16_400..16_430) {
        for scope in [Scope::Swarm, Scope::Neighbors] {
            let budget = max_broadcast_payload_size(limit, scope);
            let largest_scope = match scope {
                Scope::Swarm => DeliveryScope::Swarm(Round(u16::MAX)),
                Scope::Neighbors => DeliveryScope::Neighbors,
            };
            assert!(encoded_size(budget, largest_scope) < limit);
            assert!(encoded_size(budget + 1, largest_scope) >= limit);
            for len in [0, 127, 128, budget - 1, budget] {
                for round in [0, 127, 128, 16_383, 16_384, u16::MAX] {
                    let delivery = match scope {
                        Scope::Swarm => DeliveryScope::Swarm(Round(round)),
                        Scope::Neighbors => DeliveryScope::Neighbors,
                    };
                    assert!(encoded_size(len, delivery) < limit);
                }
            }
        }
    }
}
