use crate::competition::*;

#[test]
fn native_guid_groups_have_network_byte_order_and_reject_alternate_shapes() {
    // Independent native sscanf/store vector: first parsed 0x11223344 is
    // stored as 11 22 33 44, followed by 55 66 and 77 88, not byte-swapped.
    let native = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    assert_eq!(
        parse_guid("11223344-5566-7788-99AA-BBCCDDEEFF00"),
        Ok(native)
    );
    assert_eq!(format_guid(&native), "11223344-5566-7788-99aa-bbccddeeff00");
    for invalid in [
        "{11223344-5566-7788-99aa-bbccddeeff00}",
        "112233445566778899aabbccddeeff00",
        "11223344-5566-7788-99aa-bbccddeeff0x",
        "11223344_5566-7788-99aa-bbccddeeff00",
    ] {
        assert_eq!(parse_guid(invalid), Err(Error::InvalidGuid));
    }
}
