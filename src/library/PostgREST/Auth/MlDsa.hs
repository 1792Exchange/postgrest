{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- |
-- Module      : PostgREST.Auth.MlDsa
-- Description : ML-DSA (RFC 9964) JWS verification through Botan, which jose-jwt-botan does not support.
module PostgREST.Auth.MlDsa
  ( MlDsaAlg (..)
  , parseMlDsaAlg
  , verifyMlDsaJws
  )
where

import Jose.Jwk (Jwk (UnsupportedJwk), JwkSet (..))
import Protolude

import Botan.Low.Error qualified as Botan
import Botan.Low.PubKey qualified as Botan
import Botan.Low.PubKey.Sign qualified as Botan (SigningFlags (StandardFormatSignature))
import Botan.Low.PubKey.Verify qualified as Botan
import Data.Aeson qualified as JSON
import Data.Aeson.KeyMap qualified as KM
import Data.ByteString qualified as BS
import Data.ByteString.Base64.URL qualified as B64Url

import PostgREST.Error (JwtDecodeError (..))

data MlDsaAlg = MlDsa44 | MlDsa65 | MlDsa87 deriving (Eq, Show)

-- | "ML-DSA-44" / "ML-DSA-65" / "ML-DSA-87" to the matching constructor; anything else Nothing.
parseMlDsaAlg :: Text -> Maybe MlDsaAlg
parseMlDsaAlg = \case
  "ML-DSA-44" -> Just MlDsa44
  "ML-DSA-65" -> Just MlDsa65
  "ML-DSA-87" -> Just MlDsa87
  _ -> Nothing

-- | The JWK "alg" value of the parameter set (RFC 9964).
mlDsaAlgName :: MlDsaAlg -> Text
mlDsaAlgName MlDsa44 = "ML-DSA-44"
mlDsaAlgName MlDsa65 = "ML-DSA-65"
mlDsaAlgName MlDsa87 = "ML-DSA-87"

-- | Raw public key length in bytes (RFC 9964 §6, FIPS 204 Table 2).
pubKeyLength :: MlDsaAlg -> Int
pubKeyLength MlDsa44 = 1312
pubKeyLength MlDsa65 = 1952
pubKeyLength MlDsa87 = 2592

-- | DER SubjectPublicKeyInfo header that turns a raw public key into
--   the encoding Botan's pubKeyLoad accepts.
spkiPrefix :: MlDsaAlg -> ByteString
spkiPrefix MlDsa44 = BS.pack [0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00]
spkiPrefix MlDsa65 = BS.pack [0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00]
spkiPrefix MlDsa87 = BS.pack [0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00]

-- | Verifies a compact JWS whose protected header alg is ML-DSA, against the AKP keys in the set.
--   Nothing: the token is not three parts, its header is not base64url JSON, or its alg is not ML-DSA.
--            The caller falls through to jose-jwt-botan, which reports those cases as it does today.
--   Just (Left (BadAlgorithm _)): alg is ML-DSA but no UnsupportedJwk in the set has kty "AKP",
--            the same alg and the same kid; a header without a kid matches no key.
--   Just (Left BadCrypto): a key matched but the signature verifies against none of the matching keys,
--            pub/signature fail to decode, pub has the wrong length, or Botan throws.
--   Just (Right payload): the base64url-decoded payload bytes (JSON), signature verified.
verifyMlDsaJws :: JwkSet -> ByteString -> IO (Maybe (Either JwtDecodeError ByteString))
verifyMlDsaJws (JwkSet jwks) token =
  case BS.split dot token of
    [header64, payload64, sig64]
      | Just header <- either (const Nothing) JSON.decodeStrict (B64Url.decodeUnpadded header64),
        Just alg <- KM.lookup "alg" header >>= jsonText >>= parseMlDsaAlg ->
          Just <$> verifyWith alg (KM.lookup "kid" header >>= jsonText) header64 payload64 sig64
    _ -> pure Nothing
  where
    dot = 0x2e

    jsonText (JSON.String t) = Just t
    jsonText _ = Nothing

    verifyWith alg kid header64 payload64 sig64 =
      case matchingKeys alg kid of
        [] -> pure $ Left $ BadAlgorithm "No matching ML-DSA key in the JWKS"
        candidates ->
          case (B64Url.decodeUnpadded sig64, B64Url.decodeUnpadded payload64) of
            (Right sig, Right payload) -> do
              let signingInput = header64 <> "." <> payload64
              verified <- anyM (\pub -> verifyOne alg pub signingInput sig) candidates
              pure $ if verified then Right payload else Left BadCrypto
            _ -> pure $ Left BadCrypto

    matchingKeys alg kid =
      [ obj
      | UnsupportedJwk obj <- jwks,
        KM.lookup "kty" obj == Just (JSON.String "AKP"),
        KM.lookup "alg" obj == Just (JSON.String (mlDsaAlgName alg)),
        Just k <- [kid],
        KM.lookup "kid" obj == Just (JSON.String k)
      ]

    anyM _ [] = pure False
    anyM f (obj : rest) = do
      ok <- f obj
      if ok then pure True else anyM f rest

-- | One key against one signature; any decode, length or Botan failure is a failed match.
verifyOne :: MlDsaAlg -> JSON.Object -> ByteString -> ByteString -> IO Bool
verifyOne alg jwk signingInput sig =
  case KM.lookup "pub" jwk of
    Just (JSON.String pub64)
      | Right pub <- B64Url.decodeUnpadded (encodeUtf8 pub64),
        BS.length pub == pubKeyLength alg ->
          verifyRaw (spkiPrefix alg <> pub) `catch` \(_ :: Botan.SomeBotanException) -> pure False
    _ -> pure False
  where
    verifyRaw spki =
      bracket (Botan.pubKeyLoad spki) Botan.pubKeyDestroy $ \key ->
        -- Empty EMSA is pure ML-DSA with an empty context string.
        bracket (Botan.verifyCreate key "" Botan.StandardFormatSignature) Botan.verifyDestroy $ \ctx -> do
          Botan.verifyUpdate ctx signingInput
          Botan.verifyFinish ctx sig
