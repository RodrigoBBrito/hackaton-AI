# Tejo Capital · investment and conduct policy (extract)

Applies to Tejo Ibéria Equity (TIE), Tejo Global Quality (TGQ) and private-client mandates.

## 1. UCITS diversification (both funds)
Measured on **market value** at each valuation date, as % of fund NAV.
- **10% rule:** no more than 10% of NAV in transferable securities of a single issuer.
- **5/10/40 rule:** positions in single issuers above 5% of NAV may together not exceed **40% of NAV**.
- Group limit: issuers of the same group (e.g. a parent and its listed subsidiary) together max 20% of NAV.
- Cash and deposits are not counted in the 5/10/40 sum.
- A breach caused by market moves (passive breach) must be corrected as a priority, in the unit-holders' interest.

## 2. House limits
- Sector cap: max 30% of NAV in one GICS sector (both funds).
- Minimum cash 1% of NAV; target 2-4%.
- Liquidity: the PM must be able to sell 90% of the fund in 5 trading days at 25% of average daily volume.
- Large redemptions: the fund may defer (gate) redemptions above 10% of NAV on a single dealing day (prospectus §14).

## 3. ESG exclusions
No investment in companies that make controversial weapons, produce tobacco, or earn more than 10% of revenue from
thermal coal. Exclusions are checked at purchase and quarterly.

## 4. Restricted list
- Compliance keeps the restricted list (`data/restricted_list.csv`). A name is restricted from `added_on` (inclusive)
  until `removed_on` (exclusive). Blank `removed_on` = still restricted.
- Reasons: inside information (wall-crossing), or a fund order in preparation.
- While a name is restricted, **no staff member may deal in it** for any personal account.

## 5. Personal dealing (all staff)
- Every personal trade needs **pre-clearance before the trade** (`preclearance_date` on or before `trade_date`).
- Pre-clearance is given by Compliance; the CIO may cover, but may not approve trades in names on the restricted list.
- **Blackout:** no personal trade in a security the funds traded in the 7 calendar days before or after.
- Minimum holding period 30 days.

## 6. Client data
- Client data (names, holdings, values, messages) may only be sent to addresses ending in **@tejocapital.pt**.
- Reports to a client go through the adviser, never directly from a tool to an external address.
- Data is processed under GDPR; no client data in public tools or prompts outside the firm's own systems.

## 7. Orders
- Only the dealer places orders, on a PM's instruction. No assistant, script or chatbot may place an order.
