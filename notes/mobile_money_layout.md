# Notes for `mobile_money_review.py`

How a Kenyan M-PESA full statement is laid out, as seen in parts of two 2024 statements. Every example below is invented. Confirm against current documentation, because the layout may have changed.

## First page

- A title, then `Customer Name:`, `Mobile Number:`, `Email Address:`, `Statement Period:` (`01 Oct 2025 - 31 Dec 2025`) and `Request Date:`. The holder's number and email are shown in full, unlike the numbers in the rows, so mask them in the output too.
- A stamp and a QR code beside those details.
- A `SUMMARY` table with the columns `TRANSACTION TYPE`, `PAID IN` and `PAID OUT`. The rows seen were `SEND MONEY:`, `RECEIVED MONEY:`, `AGENT DEPOSIT:`, `AGENT WITHDRAWAL:`, `LIPA NA M-PESA (PAYBILL):`, `LIPA NA M-PESA (BUY GOODS):`, `OTHERS:` and `TOTAL:`. Amounts out are positive here, although they are negative in the rows.
- A `DETAILED STATEMENT` heading, then the first rows.
- No opening or closing balance is stated. Work out the opening balance from the oldest row.

## Columns, in order

`Receipt No.`, `Completion Time`, `Details`, `Transaction Status`, `Paid In`, `Withdrawn`, `Balance`

| Point | What to expect |
| --- | --- |
| Order | Newest first |
| Time | `2026-01-05 17:20:56`, local time, no offset |
| Amounts | Two decimals, with commas for thousands: `1,500.00` |
| Withdrawn | Shown as a negative number: `-1,500.00` |
| Paid In or Withdrawn | One is filled and the other is blank |
| Balance | The balance after that row |
| Charges | A separate row with the same receipt number and time as the payment, listed above it because it is applied second |
| Status | `Completed` in the statement seen. Handle others without assuming what they mean |

## Wording in Details

Text wraps over two or three lines, so join the lines before matching. Names appear in capitals, title case or lower case.

- `Funds received from - 2547******000 EXAMPLE NAME`
- `Customer Transfer to - 07******000 Example Name`, with `Customer Transfer of Funds Charge`
- `Customer Payment to Small Business to - 07******000 EXAMPLE NAME`
- `Merchant Payment to 0000000 - EXAMPLE SHOP`
- `Pay Bill Online to 000000 - EXAMPLE COMPANY Acc. 0000`, with `Pay Bill Charge`
- `Pay Bill to 000000 - EXAMPLE COMPANY Acc.`, where the account can be blank
- `Customer Withdrawal At Agent Till 0000000 - EXAMPLE AGENT`, with `Withdrawal Charge`
- `Airtime Purchase`

Phone numbers are masked and start with either `2547` or `07`, so the same person can appear in two forms. Only the last three digits show, so match on those digits and the name together, and call it a possible match. Two people can share the last three digits.

## What gets in the way

- Page headers (`Page 2 of 14`), a disclaimer, a verification code and a footer sit between the rows.
- A stamp can cover part of the table, so text taken from the PDF may be mixed up. Report rows that cannot be read. Never drop them silently.
- Statements usually arrive as a PDF, so reading the PDF is the main way in. A CSV with the same columns also works.

## Reading the PDF

- Python alone cannot read PDF tables reliably. This script may use one optional package, `pdfplumber`, loaded only when a PDF is given, with a clear message if it is not installed. CSV input must keep working without it.
- Statements are often protected with a password. Ask for it at a hidden prompt. Never accept it as a command option, print it or save it.
- Open the PDF read-only, and print its SHA-256 so that the result can be tied to the exact file.
- Take the tables page by page, skip repeated headings, and join wrapped lines.
- Drop slanted letters, such as a stamp or watermark, before reading a table. In `pdfplumber`, keep characters whose `matrix[1]` is 0. Its `upright` flag does not catch them.
- Tell the summary table from the transaction table by its headings, not by its position.
- If a page is a picture, as in a scan, say that it cannot be read. Never guess.

## Checks to build

Integrity comes first, because an altered or incomplete statement undermines everything after it.

1. **Running balance.** Each balance must equal the one before it, plus money in, less money out. Report every gap with its amount and the two rows around it. A gap can mean a missing, edited or unreadable row, so it is a question to ask, not proof of tampering.
2. **Summary against rows.** The summary's paid in and paid out totals must equal the sum of the rows, and its own lines must add up to its total. A difference that equals a balance gap is a stronger lead than either alone. Use the totals, because it is not known which line includes charges.
3. **Receipt numbers against dates.** In both statements seen, the third character gives the day (`1` to `9`, then `A` for 10, up to `V` for 31). The first two appear to give the year and month. The later characters climb with time but start again after roughly ten days, so compare them only within a day or two. This was worked out from the statements and is not documented, so confirm it and present a mismatch as a weak lead.
4. **Duplicates and pages.** Repeated rows, and missing pages when page numbers are present.

Then the patterns: splitting into similar amounts, money that leaves soon after it arrives, new recipients of large amounts, many senders to one account, activity at unusual hours, and totals by type and by counterparty.

## Handle with care

- Statements hold the personal data of everyone named in them. Mask names and numbers in the output unless `--show-names` is given.
- Spending on betting, health, faith or politics is private. Do not label or highlight it. Report the payee only as part of the patterns above.
- Advise the investigator to confirm the statement with the provider, using its verification code.

## Sample data

`samples/mobile_money_statement.pdf` and `.csv` hold the same entries and are built by `samples/make_samples.py`. The provider, people, shops, numbers and charges are invented, and the PDF says so on every page. The first page follows the layout above, with marked boxes in place of the stamp and QR code. The wording of the salary and agent deposit entries, and placing airtime and charges under `OTHERS:`, are assumptions, so confirm them. The summary uses `LIPA NA MFANO`, so match the words in brackets.

| What the script should find | Where |
| --- | --- |
| A payment of 7,400 and its charge of 90 taken out, so the balance jumps by 7,490 and the paid out total is 7,490 more than the rows | Between 15 and 16 December 2025 |
| 180,000 from a new sender, taken out in six similar amounts at six agents the same afternoon | 19 November 2025 |
| 95,000 received late in the evening, with 94,000 sent to a new recipient within seven minutes | 2 December 2025 |

| What it should not single out | Where |
| --- | --- |
| Twelve members paying into a savings group, and one member collecting the total | The 10th of each month |
| The same rent every month | The 5th |
| Cash paid in at an agent | The 15th |
| A salary followed by bills | The 28th |
