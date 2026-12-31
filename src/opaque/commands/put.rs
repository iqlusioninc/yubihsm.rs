//! Put an opaque object into the `YubiHSM 2`
//!
//! <https://developers.yubico.com/YubiHSM2/Commands/Put_Opaque.html>

use crate::{
    command::{self, Command},
    object,
    response::Response,
};
use serde::{Deserialize, Serialize};
use std::alloc::{Allocator, Global};

/// Request parameters for `command::put_opaque`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct PutOpaqueCommand<A = Global>
where
    A: Allocator + Default,
{
    /// Common parameters to all put object commands
    pub params: object::put::Params,

    /// Serialized object
    pub data: Vec<u8, A>,
}

impl<A> Command for PutOpaqueCommand<A>
where
    A: Allocator + Default,
{
    type ResponseType = PutOpaqueResponse;
}

/// Response from `command::put_opaque`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct PutOpaqueResponse {
    /// ID of the opaque data object
    pub object_id: object::Id,
}

impl Response for PutOpaqueResponse {
    const COMMAND_CODE: command::Code = command::Code::PutOpaqueObject;
}
