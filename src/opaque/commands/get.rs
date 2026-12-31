//! Get the public key for an asymmetric key stored on the device
//!
//! <https://developers.yubico.com/YubiHSM2/Commands/Get_Opaque.html>

use crate::{
    command::{self, Command},
    object,
    response::Response,
};
use serde::{Deserialize, Serialize};
use std::{
    alloc::{Allocator, Global},
    marker::PhantomData,
};

/// Request parameters for `command::get_opaque`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct GetOpaqueCommand<A = Global>
where
    A: Allocator + Default,
{
    /// Object ID of the key to obtain the corresponding opaque for
    pub object_id: object::Id,
    pub allocator: PhantomData<A>,
}

impl<A> Command for GetOpaqueCommand<A>
where
    A: Allocator + Default,
{
    type ResponseType = GetOpaqueResponse<A>;
}

/// Response from `command::get_opaque`
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct GetOpaqueResponse<A = Global>(pub(crate) Vec<u8, A>)
where
    A: Allocator + Default;

impl<A> Response for GetOpaqueResponse<A>
where
    A: Allocator + Default,
{
    const COMMAND_CODE: command::Code = command::Code::GetOpaqueObject;
}
