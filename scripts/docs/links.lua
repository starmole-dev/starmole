-- Turns a doc's first heading into the page title, points links between docs at the
-- rendered pages, and makes headings links to themselves.

local repo = 'https://github.com/starmole-dev/starmole/blob/main/'

function Link(link)
  local t = link.target
  if t:match('^%a[%w+.-]*:') or t:match('^#') then
    return link
  end
  local page, anchor = t:match('^([%w-]+)%.md(#?.*)$')
  if page then
    link.target = page .. '.html' .. anchor
  else
    -- Anything else in the repository (contrib/, scripts/) is read on GitHub.
    link.target = repo .. t:gsub('^%.%./', '')
  end
  return link
end

function Header(h)
  if h.level == 2 or h.level == 3 then
    -- The table of contents drops the link and keeps the text.
    h.content = { pandoc.Link(h.content, '#' .. h.identifier) }
  end
  return h
end

function Pandoc(doc)
  local first = doc.blocks[1]
  if first and first.t == 'Header' and first.level == 1 then
    doc.meta.title = first.content
    doc.blocks:remove(1)
  end
  return doc
end
